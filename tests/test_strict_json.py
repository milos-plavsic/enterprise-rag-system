import pytest

from scripts.strict_json import loads


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_rejects_non_standard_json_constants(token):
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        loads('{"nested": [0, {"value": ' + token + '}]}')
    

def test_rejects_numeric_overflow_that_would_become_infinity():
    with pytest.raises(ValueError, match="outside the finite range"):
        loads('{"measurement": 1e9999}')


def test_accepts_finite_numbers_and_nested_objects():
    assert loads('{"outer": {"integer": 3, "fraction": 1.25}}') == {
        "outer": {"integer": 3, "fraction": 1.25}
    }
