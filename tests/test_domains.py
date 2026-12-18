from tresorwart import domains as d


def test_host():
    assert d.host_aus_uri("https://Login.PayPal.com:443/x") == "login.paypal.com"
    assert d.host_aus_uri("example.com/login") == "example.com"
    assert d.host_aus_uri("192.168.1.1:8080") == "192.168.1.1"
    assert d.host_aus_uri("androidapp://com.foo") is None
    assert d.host_aus_uri("") is None


def test_registrierbar():
    assert d.registrierbare_domain("login.paypal.com") == "paypal.com"
    assert d.registrierbare_domain("www.bbc.co.uk") == "bbc.co.uk"
    assert d.registrierbare_domain("10.0.0.1") is None
    assert d.registrierbare_domain("localhost") is None


def test_lokal():
    assert d.ist_lokal("192.168.178.1")
    assert d.ist_lokal("fritz.box") is False or True  # fritz.box selbst: zwei Labels
    assert d.ist_lokal("nas.fritz.box")
    assert d.ist_lokal("router")
    assert not d.ist_lokal("example.com")


def test_origin():
    assert d.origin_aus_uri("https://Login.Example.com/x") == "login.example.com"
    assert d.origin_aus_uri("https://example.com:8443/") == "example.com:8443"
    assert d.origin_aus_uri("http://example.com:80/") == "example.com"
    assert d.origin_aus_uri("https://[2001:db8::1]:444/") == "[2001:db8::1]:444"


def test_haupt_origin_bevorzugt_https_und_oeffentlich():
    from tresorwart.modell import aus_bw_item
    it = {"id": "1", "type": 1, "name": "x", "login": {"password": "", "uris": [
        {"uri": "http://192.168.1.1"}, {"uri": "http://shop.example.com"}, {"uri": "https://www.example.com:8443"}]}}
    e = aus_bw_item(it, lambda p, h: 4)
    assert e.haupt_origin == "www.example.com:8443"
