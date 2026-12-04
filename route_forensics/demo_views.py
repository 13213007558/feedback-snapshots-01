"""Two test blueprints plus one view that is deliberately never registered.

The smorest :class:`~flask_smorest.Blueprint` drives the documentation chain.
It is mounted twice, on two prefixes, so the same view produces two routes and
two documented operations. The plain Flask :class:`~flask.Blueprint` registers
a real, callable route that never enters the OpenAPI document.
"""

from flask import Blueprint as FlaskBlueprint
from flask import jsonify

from flask_smorest import Blueprint

# smorest blueprint: every route here feeds _apidoc -> _docs -> spec.path.
catalog_blp = Blueprint("catalog", __name__)


@catalog_blp.route("/items/", methods=("GET",))
@catalog_blp.doc(summary="List catalog items")
def list_items():
    return jsonify({"items": []})


@catalog_blp.route("/items/", methods=("POST",))
@catalog_blp.doc(summary="Create a catalog item")
def create_item():
    return jsonify({"created": True}), 201


# Mounted on both prefixes. DELETE is the operation that is approved for
# hiding on the internal prefix only (see manifest.APPROVED_SUPPRESSIONS).
@catalog_blp.route("/items/<int:item_id>", methods=("GET", "DELETE"))
@catalog_blp.doc(summary="Read or remove one catalog item")
def item_detail(item_id):
    from flask import request

    if request.method == "DELETE":
        return jsonify({"deleted": item_id})
    return jsonify({"id": item_id})


# Plain Flask blueprint: real routes, but completely unknown to flask-smorest.
# This is the "declaration lost" case: nothing ever writes an _apidoc entry.
legacy_blp = FlaskBlueprint("legacy", __name__, url_prefix="/legacy")


@legacy_blp.route("/ping")
def legacy_ping():
    return jsonify({"legacy": "pong"})


@legacy_blp.route("/echo", methods=("POST",))
def legacy_echo():
    from flask import request

    return jsonify({"received": request.get_json(silent=True)})


# A fully decorated smorest view that is intentionally NEVER registered.
# It therefore has doc metadata but no matching rule in the Flask url map.
@catalog_blp.doc(summary="Draft endpoint awaiting registration")
def draft_view():
    return jsonify({"draft": True})


# Attach the same kind of metadata the route decorator would have produced so
# the candidate is genuinely "declared" even though it is not mounted.
draft_view._apidoc = {
    "manual_doc": {"summary": "Draft endpoint awaiting registration"},
}
