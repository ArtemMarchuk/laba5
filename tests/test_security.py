import pytest


@pytest.mark.parametrize('path', ['/api/products', '/api/products/search', '/api/orders', '/api/orders/1'])
def test_auth_required(client, path):
    assert client.get(path).status_code == 401


@pytest.mark.parametrize('username,foreign_id', [('alice', 2), ('bob', 1)])
def test_order_owner_boundary(client, headers, username, foreign_id):
    response = client.get(f'/api/orders/{foreign_id}', headers=headers(username))
    assert response.status_code == 404, 'Foreign order must not be disclosed'


def test_cannot_assign_owner(client, headers):
    assert client.post('/api/orders', headers=headers(), json={'product_id': 1, 'quantity': 1, 'user_id': 2}).status_code == 400


def test_create_requires_auth(client):
    assert client.post('/api/orders', json={'product_id': 1, 'quantity': 1}).status_code == 401
