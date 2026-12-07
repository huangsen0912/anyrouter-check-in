#!/usr/bin/env python3
"""
AnyRouter.top 自动签到脚本
"""

import asyncio
import hashlib
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, 'reconfigure'):
	sys.stderr.reconfigure(line_buffering=True)

import httpx
from dotenv import load_dotenv

from utils.browser import (
	BrowserLoginResult,
	has_session_cookie,
	is_logged_in,
	launch_login_context,
	load_browser_login_settings,
	login_with_email_form,
	navigate_login_page,
	prepare_browser_page,
	save_login_screenshot,
	take_pending_screenshots,
	verify_browser_login,
	wait_for_waf_ready,
)
from utils.config import AccountConfig, AppConfig, load_accounts_config
from utils.debug import debug_print, is_debug_enabled
from utils.notify import notify
from utils.proxy import get_playwright_proxy, get_proxy_server

load_dotenv()

BALANCE_HASH_FILE = 'balance_hash.txt'
LEGACY_SIGN_IN_PATH = '/api/user/sign_in'
ALREADY_CHECKED_KEYWORDS = (
	'已经签到',
	'已签到',
	'重复签到',
	'already checked',
	'already signed',
	'checked in today',
)


@dataclass
class CheckinOutcome:
	"""签到结果，quota_awarded 已换算为美元。"""

	success: bool
	already_checked: bool = False
	quota_awarded: float | None = None
	checkin_date: str | None = None
	protocol: str = 'newapi'
	message: str | None = None


def _parse_json_response(response) -> dict | None:
	try:
		payload = response.json()
	except (json.JSONDecodeError, ValueError):
		return None
	return payload if isinstance(payload, dict) else None


def _is_already_checked_message(message: str) -> bool:
	normalized = message.lower()
	return any(keyword in normalized for keyword in ALREADY_CHECKED_KEYWORDS)


def _parse_quota_awarded(value) -> float | None:
	try:
		return round(float(value) / 500000, 2)
	except (TypeError, ValueError):
		return None


def load_balance_hash():
	"""加载余额hash"""
	try:
		if os.path.exists(BALANCE_HASH_FILE):
			with open(BALANCE_HASH_FILE, 'r', encoding='utf-8') as f:
				return f.read().strip()
	except Exception:  # nosec B110
		pass
	return None


def save_balance_hash(balance_hash):
	"""保存余额hash"""
	try:
		with open(BALANCE_HASH_FILE, 'w', encoding='utf-8') as f:
			f.write(balance_hash)
	except Exception as e:
		print(f'Warning: Failed to save balance hash: {e}')


def generate_balance_hash(balances):
	"""生成余额数据的hash"""
	simple_balances = (
		{k: {'quota': v.get('quota'), 'used': v.get('used')} for k, v in balances.items()} if balances else {}
	)
	balance_json = json.dumps(simple_balances, sort_keys=True, separators=(',', ':'))
	return hashlib.sha256(balance_json.encode('utf-8')).hexdigest()[:16]


def parse_cookies(cookies_data):
	"""解析 cookies 数据"""
	if isinstance(cookies_data, dict):
		return cookies_data

	if isinstance(cookies_data, str):
		cookies_dict = {}
		for cookie in cookies_data.split(';'):
			if '=' in cookie:
				key, value = cookie.strip().split('=', 1)
				cookies_dict[key] = value
		return cookies_dict
	return {}


async def get_waf_cookies_with_browser(
	account_name: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
):
	"""使用浏览器获取 WAF cookies"""
	from cloakbrowser import launch_async

	print(f'[PROCESSING] {account_name}: Starting browser to get WAF cookies...')

	launch_kwargs: dict = {'headless': True}
	proxy = get_playwright_proxy(use_proxy=use_proxy)
	if proxy:
		launch_kwargs['proxy'] = proxy
	browser = await launch_async(**launch_kwargs)

	try:
		page = await browser.new_page()
		await prepare_browser_page(page)
		print(f'[PROCESSING] {account_name}: Access login page to get initial cookies...')

		await page.goto(login_url, wait_until='domcontentloaded')
		await wait_for_waf_ready(page)

		cookies = await page.context.cookies()

		waf_cookies = {}
		for cookie in cookies:
			cookie_name = cookie.get('name')
			cookie_value = cookie.get('value')
			if cookie_name in required_cookies and cookie_value is not None:
				waf_cookies[cookie_name] = cookie_value

		print(f'[INFO] {account_name}: Got {len(waf_cookies)} WAF cookies')

		missing_cookies = [c for c in required_cookies if c not in waf_cookies]

		if missing_cookies:
			print(f'[FAILED] {account_name}: Missing WAF cookies: {missing_cookies}')
			await browser.close()
			return None

		print(f'[SUCCESS] {account_name}: Successfully got all WAF cookies')
		await browser.close()
		return waf_cookies

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred while getting WAF cookies: {e}')
		await browser.close()
		return None


async def login_with_credentials(
	account_name: str,
	provider_config,
	provider_name: str,
	email: str,
	password: str,
) -> BrowserLoginResult | None:
	"""使用邮箱密码通过浏览器登录，返回 cookies 与拦截到的 api user id。"""
	print(f'[PROCESSING] {account_name}: Logging in with email/password...')

	login_url = f'{provider_config.domain}{provider_config.login_path}'
	settings = load_browser_login_settings(
		account_name,
		provider_name,
		persist_profile=provider_config.persist_profile,
	)
	timeout_ms = settings.wait_timeout_ms

	debug_print(
		f'[INFO] {account_name}: Browser profile={settings.profile_dir}, '
		f'persist={settings.persist_profile}, headless={settings.headless}, '
		f'humanize={settings.humanize}, timeout={timeout_ms}ms'
	)

	print(
		f'[INFO] {account_name}: Provider proxy={"enabled" if provider_config.use_proxy else "disabled"} '
		f'({provider_name})'
	)

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return None

	page = None
	try:
		page = await context.new_page()
		await prepare_browser_page(page)
		await navigate_login_page(
			page,
			login_url,
			timeout_ms,
			provider=provider_name,
			account_name=account_name,
		)

		if not await is_logged_in(page):
			if await has_session_cookie(page):
				print(f'[WARN] {account_name}: Stale session cookie on login page, forcing email login')
			await save_login_screenshot(page, provider_name, account_name, 'before-email-login')
			await login_with_email_form(
				page,
				email,
				password,
				timeout_ms,
				provider=provider_name,
				account_name=account_name,
			)
		else:
			print(f'[INFO] {account_name}: Browser profile already logged in')

		console_url = f'{provider_config.domain}/console'
		user_profile = await verify_browser_login(page, console_url, timeout_ms)
		if not user_profile:
			cookies = await context.cookies()
			cookie_names = [c.get('name') for c in cookies if c.get('name')]
			print(f'[FAILED] {account_name}: Login failed - /api/user/self not verified')
			debug_print(f'[INFO] {account_name}: Current URL: {page.url}')
			debug_print(f'[INFO] {account_name}: Got cookies: {cookie_names}')
			await save_login_screenshot(page, provider_name, account_name, 'not-authenticated')
			await context.close()
			return None

		cookies = await context.cookies()
		all_cookies = {
			cookie.get('name'): cookie.get('value') for cookie in cookies if cookie.get('name') and cookie.get('value')
		}
		api_user = str(user_profile['id']) if user_profile.get('id') is not None else None

		success_msg = f'[SUCCESS] {account_name}: Login successful, got {len(all_cookies)} cookies'
		if is_debug_enabled() and api_user:
			success_msg += f', api_user={api_user}'
		print(success_msg)
		await context.close()
		return BrowserLoginResult(cookies=all_cookies, api_user=api_user)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error during login: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'login-error')
		await context.close()
		return None


def get_user_info(client, headers, user_info_url: str):
	"""获取用户信息"""
	try:
		response = client.get(user_info_url, headers=headers, timeout=30)

		if response.status_code == 200:
			data = response.json()
			if data.get('success'):
				user_data = data.get('data', {})
				quota = round(user_data.get('quota', 0) / 500000, 2)
				used_quota = round(user_data.get('used_quota', 0) / 500000, 2)
				return {
					'success': True,
					'quota': quota,
					'used_quota': used_quota,
					'display': f':money: Current balance: ${quota}, Used: ${used_quota}',
				}
		debug_print(f'[DEBUG] User info response: HTTP {response.status_code}, body={response.text[:200]!r}')
		return {'success': False, 'error': f'Failed to get user info: HTTP {response.status_code}'}
	except Exception as e:
		return {'success': False, 'error': f'Failed to get user info: {str(e)[:50]}...'}


def _debug_json_summary(response) -> dict:
	"""提取脱敏的 JSON 响应摘要，避免把令牌写入日志。"""
	try:
		payload = response.json()
	except Exception:
		return {'body_prefix': response.text[:120]}

	summary = {
		'success': payload.get('success'),
		'code': payload.get('code'),
		'message': payload.get('message') or payload.get('msg'),
	}
	data = payload.get('data')
	if isinstance(data, dict):
		summary['data_keys'] = sorted(data.keys())
		user = data.get('user')
		if isinstance(user, dict) and user.get('id') is not None:
			summary['user_id'] = user.get('id')
	return summary


def _normalize_authorization(value: str) -> str:
	"""把用户配置的令牌统一成 Bearer 形式。"""
	value = value.strip()
	if value.lower().startswith('bearer '):
		return value
	return f'Bearer {value}'


def refresh_dashboard_access_token(client, headers: dict, domain: str, refresh_cookie: str) -> str | None:
	"""使用 new_api_refresh Cookie 换取新版 new-api dashboard access token。"""
	client.cookies.set('new_api_refresh', refresh_cookie)
	refresh_headers = {**headers, 'Content-Type': 'application/json'}
	try:
		response = client.post(f'{domain}/api/user/auth/refresh', headers=refresh_headers, content='', timeout=30)
		if response.status_code != 200:
			debug_print(f'[DEBUG] auth/refresh: HTTP {response.status_code}, {_debug_json_summary(response)}')
			return None
		payload = response.json()
		data = payload.get('data')
		access_token = data.get('access_token') if isinstance(data, dict) else None
		if not access_token:
			debug_print(f'[DEBUG] auth/refresh: {_debug_json_summary(response)}')
			return None
		print('[AUTH] Refreshed dashboard access token')
		return access_token
	except Exception as e:
		debug_print(f'[DEBUG] auth/refresh: ERROR {type(e).__name__}')
		return None


def resolve_auth_headers(
	client,
	base_headers: dict,
	user_info_url: str,
	domain: str,
	account: AccountConfig,
	all_cookies: dict,
) -> tuple[dict, dict | None]:
	"""按 direct token → refresh token → legacy session 的顺序选择可用鉴权头。"""
	candidates: list[tuple[str, dict]] = []

	if account.authorization:
		candidates.append(('configured access token', {'Authorization': _normalize_authorization(account.authorization)}))

	refresh_cookie = account.refresh_token or all_cookies.get('new_api_refresh')
	if refresh_cookie:
		access_token = refresh_dashboard_access_token(client, base_headers, domain, refresh_cookie)
		if access_token:
			candidates.append(('refreshed access token', {'Authorization': f'Bearer {access_token}'}))

	candidates.append(('legacy session cookies', {}))

	last_info = None
	for label, extra in candidates:
		candidate_headers = {**base_headers, **extra}
		user_info = get_user_info(client, candidate_headers, user_info_url)
		if user_info and user_info.get('success'):
			print(f'[AUTH] Authentication verified via {label}')
			return candidate_headers, user_info
		last_info = user_info or last_info
		if extra:
			debug_print(f'[DEBUG] Authentication candidate "{label}" failed')

	return base_headers, last_info


async def prepare_cookies(account_name: str, provider_config, user_cookies: dict) -> dict | None:
	"""准备请求所需的 cookies（可能包含 WAF cookies）"""
	waf_cookies = {}

	if provider_config.needs_waf_cookies():
		login_url = f'{provider_config.domain}{provider_config.login_path}'
		waf_cookies = await get_waf_cookies_with_browser(
			account_name,
			login_url,
			provider_config.waf_cookie_names,
			use_proxy=provider_config.use_proxy,
		)
		if not waf_cookies:
			print(f'[FAILED] {account_name}: Unable to get WAF cookies')
			return None
	else:
		print(f'[INFO] {account_name}: Bypass WAF not required, using user cookies directly')

	return {**waf_cookies, **user_cookies}


def get_checkin_status(account_name: str, client, headers: dict, checkin_url: str) -> tuple[dict | None, str | None]:
	"""查询 new-api 月度签到状态；接口不存在或格式不符时继续提交。"""
	try:
		response = client.get(
			checkin_url,
			params={'month': datetime.now().strftime('%Y-%m')},
			headers=headers,
			timeout=30,
		)
	except Exception as e:
		print(f'[WARN] {account_name}: Check-in status request failed: {e}')
		return None, None

	if response.status_code in (404, 405):
		print(f'[INFO] {account_name}: Check-in status endpoint is not available, skipping pre-check')
		return None, None
	if response.status_code in (401, 403):
		debug_print(f'[DEBUG] Check-in status response: HTTP {response.status_code}, body={response.text[:200]!r}')
		return None, f'Check-in status authentication failed: HTTP {response.status_code}'
	if response.status_code != 200:
		return None, f'Failed to get check-in status: HTTP {response.status_code}'

	payload = _parse_json_response(response)
	if not payload:
		print(f'[INFO] {account_name}: Check-in status response is not valid JSON, skipping pre-check')
		return None, None
	if payload.get('success') is False:
		return None, str(payload.get('message') or payload.get('msg') or '签到功能未启用')

	data = payload.get('data')
	if payload.get('success') is not True or not isinstance(data, dict):
		print(f'[INFO] {account_name}: Check-in status response has an unsupported format, skipping pre-check')
		return None, None
	return data, None


def execute_legacy_checkin(
	client,
	account_name: str,
	provider_config,
	headers: dict,
	*,
	sign_in_path: str | None = None,
) -> CheckinOutcome:
	"""兼容旧版 /api/user/sign_in 签到接口。"""
	print(f'[NETWORK] {account_name}: Executing legacy check-in')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	path = sign_in_path or provider_config.sign_in_path or LEGACY_SIGN_IN_PATH
	sign_in_url = f'{provider_config.domain}{path}'
	try:
		response = client.post(sign_in_url, headers=checkin_headers, timeout=30)
	except Exception as e:
		print(f'[FAILED] {account_name}: Check-in request error: {e}')
		return CheckinOutcome(False, protocol='legacy', message=str(e)[:100])

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')
	if response.status_code != 200:
		print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
		return CheckinOutcome(False, protocol='legacy', message=f'HTTP {response.status_code}')

	result = _parse_json_response(response)
	if result is None:
		if 'success' in response.text.lower():
			print(f'[SUCCESS] {account_name}: Check-in successful!')
			return CheckinOutcome(True, protocol='legacy')
		print(f'[FAILED] {account_name}: Check-in failed - Invalid response format')
		return CheckinOutcome(False, protocol='legacy', message='Invalid response format')

	if result.get('ret') == 1 or result.get('code') == 0 or result.get('success'):
		print(f'[SUCCESS] {account_name}: Check-in successful!')
		return CheckinOutcome(True, protocol='legacy')

	error_msg = str(result.get('msg') or result.get('message') or 'Unknown error')
	if _is_already_checked_message(error_msg):
		print(f'[SUCCESS] {account_name}: Already checked in today')
		return CheckinOutcome(True, already_checked=True, protocol='legacy', message=error_msg)
	print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
	return CheckinOutcome(False, protocol='legacy', message=error_msg)


def execute_newapi_checkin(client, account_name: str, provider_config, headers: dict) -> CheckinOutcome:
	"""执行 new-api 标准签到：状态预检、已签到跳过、无 body 提交。"""
	if not provider_config.sign_in_path:
		return CheckinOutcome(False, protocol='newapi', message='Check-in path is not configured')

	checkin_url = f'{provider_config.domain}{provider_config.sign_in_path}'
	status_data, status_error = get_checkin_status(account_name, client, headers, checkin_url)
	if status_error:
		print(f'[FAILED] {account_name}: {status_error}')
		return CheckinOutcome(False, protocol='newapi', message=status_error)

	if status_data is not None:
		if status_data.get('enabled') is False:
			message = '签到功能未启用'
			print(f'[FAILED] {account_name}: {message}')
			return CheckinOutcome(False, protocol='newapi', message=message)
		stats = status_data.get('stats')
		if isinstance(stats, dict) and stats.get('checked_in_today') is True:
			print(f'[SUCCESS] {account_name}: Already checked in today, skipping POST')
			return CheckinOutcome(True, already_checked=True, protocol='newapi', message='今日已签到')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	print(f'[NETWORK] {account_name}: Executing new-api check-in')
	try:
		response = client.post(checkin_url, headers=checkin_headers, timeout=30)
	except Exception as e:
		print(f'[FAILED] {account_name}: Check-in request error: {e}')
		return CheckinOutcome(False, protocol='newapi', message=str(e)[:100])

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')
	if response.status_code in (404, 405):
		print(f'[WARN] {account_name}: New-api check-in endpoint is not available, falling back to legacy sign_in')
		return execute_legacy_checkin(client, account_name, provider_config, headers, sign_in_path=LEGACY_SIGN_IN_PATH)
	if response.status_code != 200:
		print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
		return CheckinOutcome(False, protocol='newapi', message=f'HTTP {response.status_code}')

	payload = _parse_json_response(response)
	if payload is None:
		if 'success' in response.text.lower():
			print(f'[SUCCESS] {account_name}: Check-in successful!')
			return CheckinOutcome(True, protocol='newapi')
		print(f'[FAILED] {account_name}: Check-in failed - Invalid response format')
		return CheckinOutcome(False, protocol='newapi', message='Invalid response format')

	message = str(payload.get('message') or payload.get('msg') or '')
	if payload.get('success') is True:
		data = payload.get('data') if isinstance(payload.get('data'), dict) else {}
		quota_awarded = _parse_quota_awarded(data.get('quota_awarded'))
		raw_date = data.get('checkin_date')
		checkin_date = str(raw_date) if raw_date else None
		reward_text = f', reward=${quota_awarded:.2f}' if quota_awarded is not None else ''
		print(f'[SUCCESS] {account_name}: Check-in successful{reward_text}!')
		return CheckinOutcome(
			True,
			quota_awarded=quota_awarded,
			checkin_date=checkin_date,
			protocol='newapi',
			message=message,
		)

	# 部分 fork 即使使用新路径，也仍返回旧版 ret/code 结构。
	if payload.get('ret') == 1 or payload.get('code') == 0:
		print(f'[SUCCESS] {account_name}: Check-in successful!')
		return CheckinOutcome(True, protocol='newapi', message=message)

	if _is_already_checked_message(message):
		print(f'[SUCCESS] {account_name}: Already checked in today')
		return CheckinOutcome(True, already_checked=True, protocol='newapi', message=message)

	print(f'[FAILED] {account_name}: Check-in failed - {message or "Unknown error"}')
	return CheckinOutcome(False, protocol='newapi', message=message or 'Unknown error')


def execute_check_in(client, account_name: str, provider_config, headers: dict) -> CheckinOutcome:
	"""按 provider 配置选择 new-api 或 legacy 签到协议。"""
	if provider_config.checkin_protocol == 'newapi' and provider_config.sign_in_path:
		return execute_newapi_checkin(client, account_name, provider_config, headers)
	return execute_legacy_checkin(client, account_name, provider_config, headers)


def format_check_in_notification(detail: dict) -> str:
	"""格式化签到通知消息"""
	lines = [
		f'[CHECK-IN] {detail["name"]}',
		'  ━━━━━━━━━━━━━━━━━━━━',
		'  签到前',
		f'     余额: ${detail["before_quota"]:.2f}  |  累计消耗: ${detail["before_used"]:.2f}',
		'  签到后',
		f'     余额: ${detail["after_quota"]:.2f}  |  累计消耗: ${detail["after_used"]:.2f}',
	]

	has_reward = detail['check_in_reward'] != 0
	has_usage = detail['usage_increase'] != 0

	if has_reward or has_usage:
		lines.append('  ━━━━━━━━━━━━━━━━━━━━')

		if not has_reward and has_usage:
			lines.append('  今日已签到（期间有使用）')

		if has_reward:
			lines.append(f'  签到获得: +${detail["check_in_reward"]:.2f}')

		if has_usage:
			lines.append(f'  期间消耗: ${detail["usage_increase"]:.2f}')

		if detail['balance_change'] != 0:
			change_symbol = '+' if detail['balance_change'] > 0 else ''
			lines.append(f'  余额变化: {change_symbol}${detail["balance_change"]:.2f}')
	else:
		lines.extend(['  ━━━━━━━━━━━━━━━━━━━━', '  今日已签到，无变化'])

	return '\n'.join(lines)


async def check_in_account(
	account: AccountConfig, account_index: int, app_config: AppConfig
) -> tuple[bool, dict | None, dict | None, CheckinOutcome | None]:
	"""为单个账号执行签到操作"""
	account_name = account.get_display_name(account_index)
	print(f'\n[PROCESSING] Starting to process {account_name}')

	provider_config = app_config.get_provider(account.provider)
	if not provider_config:
		print(f'[FAILED] {account_name}: Provider "{account.provider}" not found in configuration')
		return False, None, None, None

	print(f'[INFO] {account_name}: Using provider "{account.provider}" ({provider_config.domain})')

	# 邮箱密码优先
	all_cookies = None
	resolved_api_user: str | None = None
	auth_method = None
	if account.has_login_credentials():
		print(f'[INFO] {account_name}: Attempting email/password login (priority)...')
		assert account.email is not None and account.password is not None
		login_result = await login_with_credentials(
			account_name,
			provider_config,
			account.provider,
			account.email,
			account.password,
		)
		if login_result:
			all_cookies = login_result.cookies
			resolved_api_user = login_result.api_user
			auth_method = 'email/password'
		else:
			print(f'[FAILED] {account_name}: Email/password login failed, will not use stale session cookies')
			return False, None, None, None
	else:
		user_cookies = parse_cookies(account.cookies)
		has_token_auth = bool(account.authorization or account.refresh_token)
		if not user_cookies and not has_token_auth:
			print(f'[FAILED] {account_name}: Invalid configuration format')
			return False, None, None, None
		all_cookies = await prepare_cookies(account_name, provider_config, user_cookies)
		auth_method = 'access token' if has_token_auth and not user_cookies else 'session cookies'

	if not all_cookies and not (account.authorization or account.refresh_token):
		return False, None, None, None
	if all_cookies is None:
		all_cookies = {}

	print(f'[AUTH] {account_name}: Using auth method -> {auth_method}')

	return run_check_in_requests(
		all_cookies,
		account,
		account_name,
		provider_config,
		api_user_override=resolved_api_user,
		use_proxy=provider_config.use_proxy,
	)


def run_check_in_requests(
	all_cookies: dict,
	account: AccountConfig,
	account_name: str,
	provider_config,
	*,
	api_user_override: str | None = None,
	use_proxy: bool = False,
) -> tuple[bool, dict | None, dict | None, CheckinOutcome | None]:
	"""执行 HTTP 签到请求（同步，避免在 async 上下文中使用阻塞 httpx）。"""
	try:
		client_kwargs: dict = {'http2': True, 'timeout': 30.0}
		proxy_url = get_proxy_server(use_proxy=use_proxy)
		if proxy_url:
			client_kwargs['proxy'] = proxy_url
			if is_debug_enabled():
				print(f'[INFO] {account_name}: HTTP client proxy enabled: {proxy_url}')
			else:
				print(f'[INFO] {account_name}: HTTP client proxy enabled')
		elif use_proxy:
			print(f'[WARN] {account_name}: Provider requires proxy but CHECKIN_PROXY_URL is not set')

		with httpx.Client(**client_kwargs) as client:
			client.cookies.update(all_cookies)
			debug_print(f'[DEBUG] {account_name}: cookie names={sorted(all_cookies)}')

			headers = {
				'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
				'Accept': 'application/json, text/plain, */*',
				'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
				'Accept-Encoding': 'gzip, deflate, br, zstd',
				'Referer': provider_config.domain,
				'Origin': provider_config.domain,
				'Connection': 'keep-alive',
				'Sec-Fetch-Dest': 'empty',
				'Sec-Fetch-Mode': 'cors',
				'Sec-Fetch-Site': 'same-origin',
			}

			api_user = api_user_override or account.api_user
			if api_user:
				headers[provider_config.api_user_key] = api_user

			user_info_url = f'{provider_config.domain}{provider_config.user_info_path}'
			headers, user_info_before = resolve_auth_headers(
				client,
				headers,
				user_info_url,
				provider_config.domain,
				account,
				all_cookies,
			)
			if user_info_before and user_info_before.get('success'):
				print(user_info_before['display'])
			elif user_info_before:
				print(user_info_before.get('error', 'Unknown error'))

			if provider_config.needs_manual_check_in():
				outcome = execute_check_in(client, account_name, provider_config, headers)
				user_info_after = get_user_info(client, headers, user_info_url)
				return outcome.success, user_info_before, user_info_after, outcome

			user_info_after = get_user_info(client, headers, user_info_url)
			if user_info_after and user_info_after.get('success'):
				print(f'[INFO] {account_name}: Check-in completed automatically (triggered by user info request)')
				return True, user_info_before, user_info_after, None
			error = user_info_after.get('error', 'Unknown error') if user_info_after else 'Unknown error'
			print(f'[FAILED] {account_name}: Auto check-in failed - {error}')
			return False, user_info_before, user_info_after, None

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred during check-in process - {str(e)[:50]}...')
		return False, None, None, None


async def main():
	"""主函数"""
	if is_debug_enabled():
		print('[INFO] DEBUG_MODE enabled')
		proxy_server = os.getenv('CHECKIN_PROXY_URL', '').strip()
		if proxy_server:
			print(f'[INFO] Proxy endpoint available: {proxy_server} (enabled per provider use_proxy)')
		else:
			print('[INFO] CHECKIN_PROXY_URL not set; providers with use_proxy=true will run without proxy')
	else:
		print('[INFO] Debug mode disabled (set DEBUG_MODE=true to enable screenshots and verbose logs)')

	print('[SYSTEM] AnyRouter.top multi-account auto check-in script started')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	app_config = AppConfig.load_from_env()
	print(f'[INFO] Loaded {len(app_config.providers)} provider configuration(s)')
	if is_debug_enabled():
		for provider_name, provider in sorted(app_config.providers.items()):
			print(f'[INFO] Provider "{provider_name}": use_proxy={provider.use_proxy}')

	accounts = load_accounts_config()
	if not accounts:
		error_msg = '[FAILED] Unable to load account configuration, program exits'
		print(error_msg)
		notify.push_message('AnyRouter Check-in Alert', error_msg, msg_type='text')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configurations')

	last_balance_hash = load_balance_hash()

	success_count = 0
	total_count = len(accounts)
	notification_content = []
	current_balances = {}
	account_check_in_details = {}
	need_notify = False
	balance_changed = False

	for i, account in enumerate(accounts):
		account_key = f'account_{i + 1}'
		try:
			success, user_info_before, user_info_after, checkin_outcome = await check_in_account(account, i, app_config)
			if success:
				success_count += 1

			should_notify_this_account = False

			if not success:
				should_notify_this_account = True
				need_notify = True
				account_name = account.get_display_name(i)
				print(f'[NOTIFY] {account_name} failed, will send notification')

			if user_info_after and user_info_after.get('success'):
				current_quota = user_info_after['quota']
				current_used = user_info_after['used_quota']
				current_balances[account_key] = {'quota': current_quota, 'used': current_used}

				if user_info_before and user_info_before.get('success'):
					before_quota = user_info_before['quota']
					before_used = user_info_before['used_quota']
					after_quota = user_info_after['quota']
					after_used = user_info_after['used_quota']

					total_before = before_quota + before_used
					total_after = after_quota + after_used

					if checkin_outcome and checkin_outcome.quota_awarded is not None:
						check_in_reward = checkin_outcome.quota_awarded
					else:
						check_in_reward = total_after - total_before
					usage_increase = after_used - before_used
					balance_change = after_quota - before_quota

					account_check_in_details[account_key] = {
						'name': account.get_display_name(i),
						'before_quota': before_quota,
						'before_used': before_used,
						'after_quota': after_quota,
						'after_used': after_used,
						'check_in_reward': check_in_reward,
						'usage_increase': usage_increase,
						'balance_change': balance_change,
						'success': success,
					}

			if should_notify_this_account:
				account_name = account.get_display_name(i)
				status = '[SUCCESS]' if success else '[FAIL]'
				account_result = f'{status} {account_name}'
				if user_info_after and user_info_after.get('success'):
					account_result += f'\n{user_info_after["display"]}'
				elif user_info_after:
					account_result += f'\n{user_info_after.get("error", "Unknown error")}'
				notification_content.append(account_result)

		except Exception as e:
			account_name = account.get_display_name(i)
			print(f'[FAILED] {account_name} processing exception: {e}')
			need_notify = True
			notification_content.append(f'[FAIL] {account_name} exception: {str(e)[:50]}...')

	current_balance_hash = generate_balance_hash(current_balances) if current_balances else None
	if current_balance_hash:
		if last_balance_hash is None:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] First run detected, will send notification with current balances')
		elif current_balance_hash != last_balance_hash:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] Balance changes detected, will send notification')
		else:
			print('[INFO] No balance changes detected')

	if balance_changed:
		for i, account in enumerate(accounts):
			account_key = f'account_{i + 1}'
			if account_key in account_check_in_details:
				detail = account_check_in_details[account_key]
				account_name = detail['name']
				account_result = format_check_in_notification(detail)
				if not any(account_name in item for item in notification_content):
					notification_content.append(account_result)

	if current_balance_hash:
		save_balance_hash(current_balance_hash)

	if need_notify and notification_content:
		summary = [
			'[STATS] Check-in result statistics:',
			f'[SUCCESS] Success: {success_count}/{total_count}',
			f'[FAIL] Failed: {total_count - success_count}/{total_count}',
		]

		if success_count == total_count:
			summary.append('[SUCCESS] All accounts check-in successful!')
		elif success_count > 0:
			summary.append('[WARN] Some accounts check-in successful')
		else:
			summary.append('[ERROR] All accounts check-in failed')

		time_info = f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'

		notify_content = '\n\n'.join([time_info, '\n'.join(notification_content), '\n'.join(summary)])
		screenshot_paths = take_pending_screenshots() if is_debug_enabled() else []
		if screenshot_paths:
			github_run_id = os.getenv('GITHUB_RUN_ID', '').strip()
			github_repo = os.getenv('GITHUB_REPOSITORY', '').strip()
			screenshot_hint = f'[SCREENSHOT] {len(screenshot_paths)} debug screenshot(s) saved'
			if github_run_id and github_repo:
				run_url = f'https://github.com/{github_repo}/actions/runs/{github_run_id}'
				screenshot_hint += f'. Download artifact `checkin-screenshots-{github_run_id}` from: {run_url}'
			else:
				screenshot_hint += ' to `checkin_screenshots/`'
			notify_content += f'\n\n{screenshot_hint}'

		print(notify_content)
		notify.push_message('AnyRouter Check-in Alert', notify_content, msg_type='text')
		print('[NOTIFY] Notification sent due to failures or balance changes')
	else:
		print('[INFO] All accounts successful and no balance changes detected, notification skipped')

	sys.exit(0 if success_count > 0 else 1)


def run_main():
	"""运行主函数的包装函数"""
	try:
		asyncio.run(main())
	except KeyboardInterrupt:
		print('\n[WARNING] Program interrupted by user')
		sys.exit(1)
	except Exception as e:
		print(f'\n[FAILED] Error occurred during program execution: {e}')
		sys.exit(1)


if __name__ == '__main__':
	run_main()
