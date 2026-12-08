from app.core.entropy import shannon_entropy


def test_entropy_empty_and_uniform():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"aaaaaaaa") == 0.0


def test_entropy_uniform_byte_distribution():
    assert shannon_entropy(bytes(range(256))) == 8.0
