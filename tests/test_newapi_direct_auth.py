"""无账号密码时直连新版 NewAPI（PAT / refresh cookie）的签到路径测试。"""

import sys
from pathlib import Path
from urllib.parse import urlparse

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import pytest

import checkin as checkin_module
from checkin import _direct_check_in_sync
from utils.config import AccountConfig, ProviderConfig

PAT = 'nap_FAKE_TOKEN_FOR_TESTS'  # noqa: S105 - 测试用占位令牌


class FakeResponse:
	def __init__(self, status_code, payload):
		self.status_code = status_code
		self._payload = payload

	def json(self):
		if self._payload is None:
			raise ValueError('not json')
		return self._payload


class FakeCookies:
	def __init__(self):
		self.updated = None

	def update(self, values):
		self.updated = dict(values)


class FakeClient:
	def __init__(self, handler, **kwargs):
		self.handler = handler
		self.cookies = FakeCookies()
		self.calls = []
		self.closed = False

	def __enter__(self):
		return self

	def __exit__(self, *exc):
		self.closed = True
		return False

	def get(self, url, *, headers=None, timeout=None, **kwargs):
		self.calls.append(('GET', urlparse(url).path, dict(headers or {})))
		return self.handler('GET', urlparse(url).path)

	def post(self, url, *, headers=None, timeout=None, **kwargs):
		self.calls.append(('POST', urlparse(url).path, dict(headers or {})))
		return self.handler('POST', urlparse(url).path)


def _provider():
	return ProviderConfig(
		name='anyrouter',
		domain='https://anyrouter.top',
		checkin_path='/api/user/checkin',
		checkin_status_path='/api/user/checkin',
		user_info_path='/api/user/self',
		api_user_key='new-api-user',
		refresh_path='/api/user/auth/refresh',
		check_in_mode='newapi',
		check_in_mode_explicit=True,
	)


def _install_client(monkeypatch, handler):
	clients = []

	def factory(**kwargs):
		client = FakeClient(handler, **kwargs)
		clients.append(client)
		return client

	monkeypatch.setattr(checkin_module.httpx, 'Client', factory)
	return clients


def _ready_handler(*, checked_in_today=False, quota_awarded=12500000):
	def handler(method, path):
		if path == '/api/user/self':
			return FakeResponse(200, {'success': True, 'data': {'quota': 500000, 'used_quota': 0}})
		if path == '/api/user/checkin' and method == 'GET':
			return FakeResponse(
				200, {'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': checked_in_today}}}
			)
		if path == '/api/user/checkin' and method == 'POST':
			return FakeResponse(
				200,
				{'success': True, 'data': {'quota_awarded': quota_awarded, 'checkin_date': '2026-12-04'}},
			)
		raise AssertionError(f'Unexpected request: {method} {path}')

	return handler


def test_pat_token_checks_in_without_browser(monkeypatch, capsys):
	clients = _install_client(monkeypatch, _ready_handler())
	account = AccountConfig(cookies=None, api_user='131857', access_token=PAT)

	success, before, after = _direct_check_in_sync(account, 'acct2', _provider(), {})

	assert success is True
	assert before is not None and after is not None
	calls = clients[0].calls
	assert [method for method, _, _ in calls] == ['GET', 'GET', 'POST', 'GET']
	assert calls[0][2]['Authorization'] == f'Bearer {PAT}'
	out = capsys.readouterr().out
	assert 'Bearer token (direct API)' in out
	assert 'Check-in successful' in out


def test_pat_token_already_checked_in_skips_post(monkeypatch, capsys):
	clients = _install_client(monkeypatch, _ready_handler(checked_in_today=True))
	account = AccountConfig(cookies=None, api_user='131857', access_token=PAT)

	success, _, _ = _direct_check_in_sync(account, 'acct2', _provider(), {})

	assert success is True
	assert [method for method, _, _ in clients[0].calls] == ['GET', 'GET', 'GET']
	assert 'Already checked in today' in capsys.readouterr().out


def test_pat_token_rejected_reports_scope_hint(monkeypatch, capsys):
	def handler(method, path):
		if path == '/api/user/self':
			return FakeResponse(403, {'success': False, 'message': 'ACCESS_TOKEN_SCOPE_DENIED'})
		raise AssertionError(f'Unexpected request: {method} {path}')

	clients = _install_client(monkeypatch, handler)
	account = AccountConfig(cookies=None, api_user='131857', access_token=PAT)

	success, _, after = _direct_check_in_sync(account, 'acct2', _provider(), {})

	assert success is False
	assert after is None
	assert [method for method, _, _ in clients[0].calls] == ['GET']
	out = capsys.readouterr().out
	assert 'token 直连失败' in out
	assert 'scope' in out


def test_refresh_cookie_rotates_token_then_checks_in(monkeypatch, capsys):
	def handler(method, path):
		if path == '/api/user/auth/refresh':
			return FakeResponse(
				200, {'success': True, 'data': {'access_token': 'rotated-access', 'token_type': 'Bearer'}}
			)
		if path == '/api/user/self':
			return FakeResponse(200, {'success': True, 'data': {'quota': 500000, 'used_quota': 0}})
		if path == '/api/user/checkin' and method == 'GET':
			return FakeResponse(200, {'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': True}}})
		raise AssertionError(f'Unexpected request: {method} {path}')

	clients = _install_client(monkeypatch, handler)
	account = AccountConfig(cookies={'new_api_refresh': 'refresh-value'}, api_user='131857')

	success, _, _ = _direct_check_in_sync(account, 'acct2', _provider(), {'new_api_refresh': 'refresh-value'})

	assert success is True
	calls = clients[0].calls
	assert [method for method, _, _ in calls] == ['POST', 'GET', 'GET', 'GET']
	assert calls[0][1] == '/api/user/auth/refresh'
	assert calls[1][2]['Authorization'] == 'Bearer rotated-access'  # noqa: S105 - 断言测试用固定值
	out = capsys.readouterr().out
	assert 'refresh cookie 轮换' in out


def test_refresh_cookie_rejected_reports_relogin(monkeypatch, capsys):
	def handler(method, path):
		if path == '/api/user/auth/refresh':
			return FakeResponse(401, {'success': False, 'message': 'unauthorized'})
		raise AssertionError(f'Unexpected request: {method} {path}')

	clients = _install_client(monkeypatch, handler)
	account = AccountConfig(cookies={'new_api_refresh': 'expired'}, api_user='131857')

	success, before, after = _direct_check_in_sync(account, 'acct2', _provider(), {'new_api_refresh': 'expired'})

	assert success is False
	assert before is None and after is None
	assert [method for method, _, _ in clients[0].calls] == ['POST']
	out = capsys.readouterr().out
	assert 'refresh cookie 已失效' in out


def test_session_cookie_only_reports_missing_credentials(monkeypatch, capsys):
	def handler(method, path):
		raise AssertionError(f'Unexpected request: {method} {path}')

	clients = _install_client(monkeypatch, handler)
	account = AccountConfig(cookies={'session': 'legacy'}, api_user='131857')

	success, _, _ = _direct_check_in_sync(account, 'acct2', _provider(), {'session': 'legacy'})

	assert success is False
	assert clients[0].calls == []
	out = capsys.readouterr().out
	assert '未配置 access_token' in out


@pytest.mark.asyncio
async def test_check_in_account_uses_direct_path_without_password(monkeypatch):
	"""newapi 策略下无密码但有 PAT 时走直连，而不是直接判失败。"""
	seen = {}

	async def fake_direct_check_in(acc, account_name, provider_config, all_cookies):
		seen['token'] = acc.access_token
		return True, {'success': True}, {'success': True}

	monkeypatch.setattr(checkin_module, 'run_newapi_direct_check_in', fake_direct_check_in)

	account = AccountConfig(cookies=None, api_user='131857', access_token=PAT)
	app_config = checkin_module.AppConfig(providers={'anyrouter': _provider()})
	result = await checkin_module.check_in_account(account, 0, app_config)

	assert result == (True, {'success': True}, {'success': True})
	assert seen['token'] == PAT
