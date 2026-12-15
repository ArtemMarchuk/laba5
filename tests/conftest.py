import pytest
from app.main import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'test.sqlite3')})
    return app.test_client()


@pytest.fixture
def headers(client):
    def login(username='alice'):
        response = client.post('/api/login', json={'username': username, 'password': f'{username}-demo-password'})
        assert response.status_code == 200
        return {'Authorization': 'Bearer ' + response.json['access_token']}
    return login
