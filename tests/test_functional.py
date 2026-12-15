def test_health(client):
    assert client.get('/health').json == {'status': 'ok'}


def test_login(client, headers):
    assert headers()['Authorization'].startswith('Bearer ')
    assert client.post('/api/login', json={'username': 'alice', 'password': 'wrong'}).status_code == 401


def test_products(client, headers):
    h = headers()
    assert len(client.get('/api/products', headers=h).json) == 3
    assert client.get('/api/products/search?q=Mouse', headers=h).json[0]['id'] == 2


def test_list_own_orders(client, headers):
    assert [x['id'] for x in client.get('/api/orders', headers=headers()).json] == [1]
    assert [x['id'] for x in client.get('/api/orders', headers=headers('bob')).json] == [2]


def test_read_own_order(client, headers):
    assert client.get('/api/orders/1', headers=headers()).status_code == 200
    assert client.get('/api/orders/9999', headers=headers()).status_code == 404


def test_create_order(client, headers):
    h = headers()
    response = client.post('/api/orders', headers=h, json={'product_id': 2, 'quantity': 3})
    assert response.status_code == 201
    assert response.json['user_id'] == 1
    assert client.get('/api/orders/' + str(response.json['id']), headers=h).json['quantity'] == 3
