import pytest
import yaml

SECRET = "s3cr3t-owner-only"

SYNTAX_DOC = "service: web\napi_token: @%s\n" % SECRET
CONSTRUCT_DOC = "service: web\n? [api_token, %s]\n: value\n" % SECRET


def _load_error(doc):
    with pytest.raises(yaml.YAMLError) as excinfo:
        yaml.safe_load(doc)
    return excinfo.value


def test_syntax_error_public_view_hides_snippet():
    err = _load_error(SYNTAX_DOC)
    public = err.public_str()
    assert SECRET not in public
    assert "api_token" not in public
    assert 'line %d, column %d' % (
            err.problem_mark.line+1, err.problem_mark.column+1) in public
    assert err.context in public
    assert err.problem in public


def test_construct_error_public_view_keeps_both_marks():
    err = _load_error(CONSTRUCT_DOC)
    public = err.public_str()
    assert SECRET not in public
    assert 'line %d, column %d' % (
            err.context_mark.line+1, err.context_mark.column+1) in public
    assert 'line %d, column %d' % (
            err.problem_mark.line+1, err.problem_mark.column+1) in public
    assert err.context in public
    assert err.problem in public


def test_error_category_preserved():
    assert type(_load_error(SYNTAX_DOC)).__name__ == 'ScannerError'
    assert type(_load_error(CONSTRUCT_DOC)).__name__ == 'ConstructorError'


def test_internal_str_still_shows_full_snippet():
    for doc in (SYNTAX_DOC, CONSTRUCT_DOC):
        err = _load_error(doc)
        assert SECRET in str(err)
        assert SECRET not in err.public_str()
        assert err.problem_mark.get_snippet() is not None
