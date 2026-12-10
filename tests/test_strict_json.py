import pytest

from scripts.strict_json import loads
from strict_json import loads as application_loads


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


def test_application_parser_rejects_duplicate_and_non_finite_json():
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        application_loads('{"identity":{"role":"analyst","role":"manager"}}')
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        application_loads('{"policy": NaN}')
