"""Application factory wiring the blueprints and the approval policy together.

Documentation chain exercised here:

1. ``@catalog_blp.route`` stores operation metadata in ``Blueprint._docs``.
2. ``Api.register_blueprint`` calls ``register_views_in_doc`` which turns each
   Flask rule into an OpenAPI path via the apispec Flask plugin.
3. The catalog blueprint is registered twice, on ``/public`` and ``/internal``,
   so the same view is documented on both prefixes.
4. :func:`apply_approved_suppressions` then removes only the reviewed
   operations from the finished spec, leaving the routes themselves callable.
"""

from flask import Flask

from flask_smorest import Api

from .audit import flaskpath2openapi
from .demo_views import catalog_blp, legacy_blp
from .manifest import ApprovalLedger


def create_app(ledger: ApprovalLedger | None = None) -> Flask:
    ledger = ledger or ApprovalLedger()

    app = Flask(__name__)
    app.config.update(
        API_TITLE="Route Forensics Demo",
        API_VERSION="1",
        OPENAPI_VERSION="3.0.2",
    )
    api = Api(app)

    # Same view mounted on two prefixes -> two routes, two documented paths.
    api.register_blueprint(catalog_blp, name="public", url_prefix="/public")
    api.register_blueprint(catalog_blp, name="internal", url_prefix="/internal")

    # Plain Flask blueprint: registered in the url map, never in the spec.
    app.register_blueprint(legacy_blp)

    apply_approved_suppressions(api, app, ledger)
    app.extensions["route_forensics"] = {"api": api, "ledger": ledger}
    return app


def apply_approved_suppressions(api: Api, app: Flask, ledger: ApprovalLedger):
    """Remove ledger-approved operations from the generated spec only.

    Suppression is matched on the OpenAPI path produced from the real Flask
    rule, so it cannot drift from the routing table. Routes stay mounted.
    """

    removed: list[tuple[str, str]] = []
    for rule in app.url_map.iter_rules():
        openapi_path = flaskpath2openapi(rule.rule)
        for method in rule.methods - {"OPTIONS", "HEAD"}:
            method_l = method.lower()
            if ledger.is_suppressed(openapi_path, method_l):
                path_item = api.spec._paths.get(openapi_path)
                if path_item is not None and method_l in path_item:
                    del path_item[method_l]
                    removed.append((openapi_path, method_l))
                    if not path_item:
                        api.spec._paths.pop(openapi_path, None)
    app.extensions.setdefault("route_forensics", {})["suppressed"] = removed
    return removed
