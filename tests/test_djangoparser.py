import pytest

from tests.apps.django_app.base.wsgi import application
from webargs.testing import CommonTestCase


class TestDjangoParser(CommonTestCase):
    def create_app(self):
        return application

    @pytest.mark.skip(
        reason="skipping because DjangoParser does not implement handle_error"
    )
    def test_use_args_with_validation(self):
        pass

    def test_parsing_in_class_based_view(self, testapp):
        assert testapp.get("/echo_cbv?name=Fred").json == {"name": "Fred"}
        assert testapp.post_json("/echo_cbv", {"name": "Fred"}).json == {"name": "Fred"}

    def test_use_args_in_class_based_view(self, testapp):
        res = testapp.get("/echo_use_args_cbv?name=Fred")
        assert res.json == {"name": "Fred"}
        res = testapp.post_json("/echo_use_args_cbv", {"name": "Fred"})
        assert res.json == {"name": "Fred"}

    def test_use_args_in_class_based_view_with_path_param(self, testapp):
        res = testapp.get("/echo_use_args_with_path_param_cbv/42?name=Fred")
        assert res.json == {"name": "Fred"}

    def test_parse_querystring_args_async(self, testapp):
        assert testapp.get("/async_echo?name=Fred").json == {"name": "Fred"}

    def test_async_use_args_decorator(self, testapp):
        assert testapp.get("/async_echo_use_args?name=Fred").json == {"name": "Fred"}

    def test_two_requests_use_independent_schema_instances(self, testapp):
        first = testapp.get("/scoped_schema?fields=first&first=1&second=2").json
        second = testapp.get("/scoped_schema?fields=second&first=1&second=2").json

        assert first["schema_id"] != second["schema_id"]
        assert first["data"] == {"first": 1}
        assert second["data"] == {"second": 2}
        assert first["diagnostics"] == [
            {"schema_id": first["schema_id"], "data": {"first": 1}}
        ]
        assert second["diagnostics"] == [
            {"schema_id": second["schema_id"], "data": {"second": 2}}
        ]

    def test_mapping_argmap_diagnostics_follow_request(self, testapp):
        first = testapp.get("/scoped_mapping?first=1")
        second = testapp.get("/scoped_mapping?second=2")

        assert first.json["args"] == {"first": 1}
        assert second.json["args"] == {"second": 2}
        assert first.json["diagnostics"] == [
            {
                "schema_id": first.json["diagnostics"][0]["schema_id"],
                "data": {"first": 1},
            }
        ]
        assert second.json["diagnostics"] == [
            {
                "schema_id": second.json["diagnostics"][0]["schema_id"],
                "data": {"second": 2},
            }
        ]
        assert (
            first.json["diagnostics"][0]["schema_id"]
            != second.json["diagnostics"][0]["schema_id"]
        )

    def test_validation_error_belongs_to_the_failing_request(self, testapp):
        bad = testapp.get("/scoped_schema?fields=first&first=nope", expect_errors=True)
        good = testapp.get("/scoped_schema?fields=first&first=1")

        assert bad.status_code == 422
        assert bad.json == {"query": {"first": ["Not a valid integer."]}}
        assert good.json["data"] == {"first": 1}
