"""session cookie + New-Api-User 直连新版 NewAPI 的签到路径测试。"""

import sys
from pathlib import Path
from urllib.parse import urlparse

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import pytest

import checkin as checkin_module
from checkin import _cookie_check_in_sync
from utils.config import AccountConfig, ProviderConfig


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


def _account(**overrides):
	data = {'cookies': {'session': 'user-session'}, 'api_user': '12345'}
	data.update(overrides)
	return AccountConfig(**data)


def test_cookie_session_check_in_success(monkeypatch, capsys):
	def handler(method, path):
		if path == '/api/user/self':
			return FakeResponse(200, {'success': True, 'data': {'quota': 500000, 'used_quota': 0}})
		if path == '/api/user/checkin' and method == 'GET':
			return FakeResponse(200, {'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': False}}})
		if path == '/api/user/checkin' and method == 'POST':
			return FakeResponse(
				200,
				{'success': True, 'data': {'quota_awarded': 12500000, 'checkin_date': '2026-12-04'}},
			)
		raise AssertionError(f'Unexpected request: {method} {path}')

	clients = _install_client(monkeypatch, handler)
	success, before, after = _cookie_check_in_sync(_account(), 'acct2', _provider(), {'session': 'user-session'})

	assert success is True
	assert before is not None and after is not None
	methods = [method for method, _, _ in clients[0].calls]
	assert methods == ['GET', 'GET', 'POST', 'GET']
	headers = clients[0].calls[0][2]
	assert headers['new-api-user'] == '12345'
	out = capsys.readouterr().out
	assert 'Check-in successful' in out


def test_cookie_session_expired_reports_hint(monkeypatch, capsys):
	def handler(method, path):
		if path == '/api/user/self':
			return FakeResponse(401, {'success': False, 'message': 'unauthorized'})
		raise AssertionError(f'Unexpected request: {method} {path}')

	clients = _install_client(monkeypatch, handler)
	success, before, after = _cookie_check_in_sync(_account(), 'acct2', _provider(), {'session': 'stale'})

	assert success is False
	assert after is None
	assert [method for method, _, _ in clients[0].calls] == ['GET', 'GET']
	out = capsys.readouterr().out
	assert 'session cookie 直连失败' in out
	assert '对照探测（不带 new-api-user 头）HTTP 401' in out
	assert 'session cookie 已过期' in out


def test_cookie_session_already_checked_in_skips_post(monkeypatch, capsys):
	def handler(method, path):
		if path == '/api/user/self':
			return FakeResponse(200, {'success': True, 'data': {'quota': 500000, 'used_quota': 0}})
		if path == '/api/user/checkin':
			return FakeResponse(200, {'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': True}}})
		raise AssertionError(f'Unexpected request: {method} {path}')

	clients = _install_client(monkeypatch, handler)
	success, before, after = _cookie_check_in_sync(_account(), 'acct2', _provider(), {'session': 'user-session'})

	assert success is True
	assert [method for method, _, _ in clients[0].calls] == ['GET', 'GET', 'GET']
	out = capsys.readouterr().out
	assert 'Already checked in today' in out


def test_cookie_session_turnstile_error_asks_for_credentials(monkeypatch, capsys):
	def handler(method, path):
		if path == '/api/user/self':
			return FakeResponse(200, {'success': True, 'data': {'quota': 500000, 'used_quota': 0}})
		if path == '/api/user/checkin' and method == 'GET':
			return FakeResponse(200, {'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': False}}})
		if path == '/api/user/checkin' and method == 'POST':
			return FakeResponse(200, {'success': False, 'message': 'Turnstile token is empty'})
		raise AssertionError(f'Unexpected request: {method} {path}')

	_install_client(monkeypatch, handler)
	success, _, _ = _cookie_check_in_sync(_account(), 'acct2', _provider(), {'session': 'user-session'})

	assert success is False
	out = capsys.readouterr().out
	assert 'Turnstile' in out
	assert 'username/email + password' in out


@pytest.mark.asyncio
async def test_check_in_account_uses_cookie_path_without_password(monkeypatch):
	"""newapi 策略下没有密码但有 cookies 时走 cookie 直连，而不是直接判失败。"""
	probes = []

	async def fake_prepare_cookies(account_name, provider_config, user_cookies):
		probes.append(user_cookies)
		return {**user_cookies, 'acw_tc': 'fresh'}

	async def fake_cookie_check_in(account, account_name, provider_config, all_cookies):
		probes.append(all_cookies)
		return True, {'success': True}, {'success': True}

	monkeypatch.setattr(checkin_module, 'prepare_cookies', fake_prepare_cookies)
	monkeypatch.setattr(checkin_module, 'run_newapi_cookie_check_in', fake_cookie_check_in)

	account = _account()
	app_config = checkin_module.AppConfig(providers={'anyrouter': _provider()})
	result = await checkin_module.check_in_account(account, 0, app_config)

	assert result == (True, {'success': True}, {'success': True})
	assert probes[1] == {'session': 'user-session', 'acw_tc': 'fresh'}
