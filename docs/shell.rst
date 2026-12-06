Restricted Shell Catalog
========================

``flask shell`` normally adds the ``db`` instance and every registered model to the
shell's namespace. If console operators are only allowed to inspect approved models,
enable the restricted shell catalog for those applications instead.


Configuration
-------------

Set :data:`.SQLALCHEMY_SHELL_CATALOG` before calling :meth:`.SQLAlchemy.init_app`, or
pass the ``shell_catalog_models`` parameter to :class:`.SQLAlchemy`. The value maps an
approved model's fully qualified name, ``module:qualname``, to the columns that may be
shown.

.. code-block:: python

    app.config["SQLALCHEMY_SHELL_CATALOG"] = {
        "myapp.models:User": {"id": "id", "name": "display_name"},
        "myapp.models:Post": ["id", "title"],
    }

A fully qualified name is used instead of only the class name because multiple
applications, and multiple models in one application, can define classes with the same
display name.
Only models whose full name is listed are part of the catalog. Models that are not
approved do not appear in the shell namespace, and the ``db`` instance is not added.

The catalog is built when the shell starts. An approved model must be registered by
the application and its bind must be configured; otherwise building the catalog raises
:class:`.ShellCatalogError`. That keeps a missing or mistyped approval from silently
delivering a different model. The ``shell_catalog_models`` parameter is a default for
applications that do not set the config, and skips approvals that do not resolve for
that application. Set the config explicitly when a missing approval should be an error.

Each field value can be a column name, a sequence or set of column names, or a dict
mapping column names to output labels. Use ``None`` as a label to keep the column name.
Fields are validated against the model's mapped columns. An unknown column raises an
error when the catalog is built, so a typo cannot silently widen the projection.


Using the Catalog
-----------------

When the restricted mode is enabled, ``flask shell`` includes the approved model
entries, ``catalog``, and ``find`` instead of ``db`` and unapproved model classes. The
entry variable is the public name from the catalog, so a model named ``"User"`` can be
used directly.

.. code-block:: pycon

    >>> catalog.catalog()
    {'User': 'myapp.models:User', 'Post': 'myapp.models:Post'}

    >>> user = find("User")
    >>> user.bind_key
    'auth'
    >>> user.fields
    ('id', 'display_name')
    >>> user.rows(limit=5)
    [{'id': 1, 'display_name': 'Admin'}]

``catalog.catalog()`` returns a copy of the public names. ``catalog["User"]`` and
``find("User")`` return an approved :class:`.ShellModel`. ``rows`` reads directly from
the model's bind engine and selects only the approved columns, so internal columns are
never loaded. ``catalog.approved`` returns a copy of the approved names and field
mappings.

When several approved models have the same display name, those entries are named
``"<bind>_<Name>"``, such as ``"auth_User"``, so the approved source is explicit. Reading
always uses the engine the approved model's table is registered with.


Ordinary Shells
---------------

An application that does not set :data:`.SQLALCHEMY_SHELL_CATALOG` keeps the normal
behavior. Its shell has ``db`` and every registered model class, including when another
application backed by the same :class:`.SQLAlchemy` instance uses the restricted mode.
This is configured per application, so a maintainer's normal shell is not changed.

The restricted mode limits shell variables and the columns returned by ``rows``. It is
not a Python sandbox. Use the application's deployment permissions to limit what shell
users can import, execute, or access directly.

.. versionadded:: 3.2
