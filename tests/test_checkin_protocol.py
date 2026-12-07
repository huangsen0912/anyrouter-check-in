import json
from typing import Literal

import httpx
import pytest

from checkin import execute_check_in, execute_newapi_checkin, resolve_auth_headers
from utils.config import AccountConfig, AppConfig, ProviderConfig, load_accounts_config


@pytest.mark.parametrize(
	'account',
	[
		{'name': '主账号', 'authorization': 'Bearer eyJ.test.sig', 'api_user': '60366'},
		{'name': '主账号', 'authorization': 'eyJ.test.sig'},
		{'name': '主账号', 'access_token': 'eyJ.test.sig', 'api_user': '60366'},
		{'name': '主账号', 'refresh_token': 'refresh-value', 'api_user': '60366'},
		{'name': '主账号', 'new_api_refresh': 'refresh-value'},
	],
)
def test_load_accounts_config_accepts_token_credentials(monkeypatch, account):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([account], ensure_ascii=False))
	accounts = load_accounts_config()
	assert accounts is not None and len(accounts) == 1
	assert accounts[0].authorization or accounts[0].refresh_token


def test_load_accounts_config_rejects_account_without_credentials(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'name': '空账号', 'api_user': '60366'}]))
	assert load_accounts_config() is None


def make_provider(
	protocol: Literal['newapi', 'legacy'] = 'newapi', sign_in_path: str | None = '/api/user/checkin'
) -> ProviderConfig:
	return ProviderConfig(
		name='anyrouter',
		domain='https://anyrouter.top',
		sign_in_path=sign_in_path,
		checkin_protocol=protocol,
	)


def status_response(checked_in_today: bool, *, enabled: bool = True) -> httpx.Response:
	return httpx.Response(
		200,
		json={
			'success': True,
			'data': {
				'enabled': enabled,
				'stats': {'checked_in_today': checked_in_today},
			},
		},
	)


def test_builtin_anyrouter_uses_newapi_protocol(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	config = AppConfig.load_from_env()

	assert config.providers['anyrouter'].sign_in_path == '/api/user/checkin'
	assert config.providers['anyrouter'].checkin_protocol == 'newapi'
	assert config.providers['agentrouter'].checkin_protocol == 'legacy'


def test_custom_provider_defaults_to_legacy_protocol():
	provider = ProviderConfig.from_dict('custom', {'domain': 'https://custom.example.com'})

	assert provider.checkin_protocol == 'legacy'


def test_newapi_already_checked_skips_post(mocker):
	client = mocker.Mock()
	client.get.return_value = status_response(True)

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is True
	assert outcome.already_checked is True
	assert outcome.protocol == 'newapi'
	client.post.assert_not_called()
	month = client.get.call_args.kwargs['params']['month']
	assert len(month) == 7
	assert month[4] == '-'


def test_newapi_success_parses_reward_without_request_body(mocker):
	client = mocker.Mock()
	client.get.return_value = status_response(False)
	client.post.return_value = httpx.Response(
		200,
		json={
			'success': True,
			'message': '签到成功',
			'data': {'quota_awarded': 500000, 'checkin_date': '2026-12-07'},
		},
	)

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is True
	assert outcome.already_checked is False
	assert outcome.quota_awarded == pytest.approx(1.0)
	assert outcome.checkin_date == '2026-12-07'
	assert outcome.protocol == 'newapi'
	client.post.assert_called_once()
	assert client.post.call_args.args[0] == 'https://anyrouter.top/api/user/checkin'
	assert 'json' not in client.post.call_args.kwargs
	assert 'data' not in client.post.call_args.kwargs


def test_newapi_already_checked_message_is_success(mocker):
	client = mocker.Mock()
	client.get.return_value = status_response(False)
	client.post.return_value = httpx.Response(200, json={'success': False, 'message': '今日已签到'})

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is True
	assert outcome.already_checked is True
	assert outcome.message == '今日已签到'


def test_newapi_post_404_falls_back_to_legacy(mocker):
	client = mocker.Mock()
	client.get.return_value = httpx.Response(404)
	client.post.side_effect = [
		httpx.Response(404),
		httpx.Response(200, json={'ret': 1}),
	]

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is True
	assert outcome.protocol == 'legacy'
	assert client.post.call_count == 2
	assert client.post.call_args_list[0].args[0] == 'https://anyrouter.top/api/user/checkin'
	assert client.post.call_args_list[1].args[0] == 'https://anyrouter.top/api/user/sign_in'


def test_newapi_status_auth_error_does_not_post(mocker):
	client = mocker.Mock()
	client.get.return_value = httpx.Response(401)

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is False
	assert outcome.message is not None
	assert 'authentication failed' in outcome.message
	client.post.assert_not_called()


def test_newapi_disabled_does_not_post(mocker):
	client = mocker.Mock()
	client.get.return_value = status_response(False, enabled=False)

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is False
	assert outcome.message == '签到功能未启用'
	client.post.assert_not_called()


def test_newapi_status_404_still_attempts_newapi_post(mocker):
	client = mocker.Mock()
	client.get.return_value = httpx.Response(404)
	client.post.return_value = httpx.Response(200, json={'success': True, 'message': '签到成功', 'data': {}})

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is True
	assert outcome.protocol == 'newapi'
	client.post.assert_called_once()


def test_newapi_accepts_legacy_ret_response_on_new_path(mocker):
	client = mocker.Mock()
	client.get.return_value = httpx.Response(404)
	client.post.return_value = httpx.Response(200, json={'ret': 1})

	outcome = execute_newapi_checkin(client, 'Account 1', make_provider(), {})

	assert outcome.success is True
	assert outcome.protocol == 'newapi'


def test_legacy_protocol_posts_directly_without_status_precheck(mocker):
	client = mocker.Mock()
	client.post.return_value = httpx.Response(200, json={'success': True})
	provider = make_provider('legacy', '/api/user/sign_in')

	outcome = execute_check_in(client, 'Account 1', provider, {})

	assert outcome.success is True
	assert outcome.protocol == 'legacy'
	client.get.assert_not_called()
	client.post.assert_called_once()


def user_info_response() -> httpx.Response:
	return httpx.Response(200, json={'success': True, 'data': {'quota': 0, 'used_quota': 0}})


def test_resolve_auth_headers_uses_configured_token(mocker):
	client = mocker.Mock()
	client.get.return_value = user_info_response()
	account = AccountConfig(cookies={}, authorization='jwt-token')

	headers, info = resolve_auth_headers(
		client, {}, 'https://anyrouter.top/api/user/self', 'https://anyrouter.top', account, {}
	)

	assert headers['Authorization'] == 'Bearer jwt-token'
	assert info['success'] is True
	client.post.assert_not_called()


def test_resolve_auth_headers_refreshes_dashboard_token(mocker):
	client = mocker.Mock()
	client.post.return_value = httpx.Response(200, json={'success': True, 'data': {'access_token': 'fresh-jwt'}})
	client.get.return_value = user_info_response()
	account = AccountConfig(cookies={}, refresh_token='refresh-cookie')

	headers, info = resolve_auth_headers(
		client, {}, 'https://anyrouter.top/api/user/self', 'https://anyrouter.top', account, {}
	)

	assert headers['Authorization'] == 'Bearer fresh-jwt'
	assert info['success'] is True
	client.cookies.set.assert_called_once_with('new_api_refresh', 'refresh-cookie')


def test_resolve_auth_headers_falls_back_to_legacy_session(mocker):
	client = mocker.Mock()
	client.get.return_value = user_info_response()
	account = AccountConfig(cookies={'session': 'legacy-session'})

	headers, info = resolve_auth_headers(
		client, {}, 'https://anyrouter.top/api/user/self', 'https://anyrouter.top', account, {'session': 'legacy-session'}
	)

	assert 'Authorization' not in headers
	assert info['success'] is True
	client.post.assert_not_called()
