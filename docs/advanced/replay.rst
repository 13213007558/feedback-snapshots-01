.. _replay-feature:

Replay Project Generation
-------------------------

*New in Cookiecutter 1.1*

On invocation **Cookiecutter** dumps a json file to ``~/.cookiecutter_replay/`` which enables you to *replay* later on.

In other words, it persists your **input** for a template and fetches it when you run the same template again.

Example for a replay file (which was created via ``cookiecutter gh:hackebrot/cookiedozer``):

.. code-block:: JSON

    {
        "cookiecutter": {
            "app_class_name": "FooBarApp",
            "app_title": "Foo Bar",
            "email": "raphael@example.com",
            "full_name": "Raphael Pierzina",
            "github_username": "hackebrot",
            "kivy_version": "1.8.0",
            "project_slug": "foobar",
            "short_description": "A sleek slideshow app that supports swipe gestures.",
            "version": "0.1.0",
            "year": "2015"
        }
    }

To fetch this context data without being prompted on the command line you can use either of the following methods.

Pass the according option on the CLI:

.. code-block:: bash

    cookiecutter --replay gh:hackebrot/cookiedozer


Or use the Python API:

.. code-block:: python

    from cookiecutter.main import cookiecutter
    cookiecutter('gh:hackebrot/cookiedozer', replay=True)

This feature comes in handy if, for instance, you want to create a new project from an updated template.

Custom replay file
~~~~~~~~~~~~~~~~~~

*New in Cookiecutter 2.0*

To specify a custom filename, you can use the ``--replay-file`` option:

.. code-block:: bash

    cookiecutter --replay-file ./cookiedozer.json gh:hackebrot/cookiedozer

This may be useful to run the same replay file over several machines, in tests or when a user of the template reports a problem.

Replay retention rules
~~~~~~~~~~~~~~~~~~~~~~

*New in Cookiecutter 2.8*

Some values are needed to generate a project but should not be persisted in a
replay file, for example credentials or account identifiers. Templates and the
tools that embed them can restrict what replay may save and reuse:

.. code-block:: python

    from cookiecutter.main import cookiecutter

    cookiecutter(
        'cookiecutter-service/',
        replay_exclude_fields=['api_token', 'account_id'],
    )

``replay_keep_fields`` is an allowlist: when it is set, only the listed
variables are written to the replay file. ``replay_exclude_fields`` is a
denylist and takes precedence over the allowlist. Both accept an iterable of
variable names and can also be set in the user config:

.. code-block:: yaml

    replay_keep_fields:
      - project_name
      - package_name
    replay_exclude_fields:
      - api_token

Filtering applies in both directions. A value listed in
``replay_exclude_fields`` is not written by ``dump``, and it is removed again
when an older replay file is loaded, so a value that predates the policy cannot
be carried into a new project. ``_template``, ``_output_dir``, ``_repo_dir``
and ``_checkout`` are bookkeeping entries and are always kept.

Unrestricted variables keep working as before. Retained values are still
available when rendering the defaults of later fields, and ``extra_context``
still overrides anything read from a replay file.

When a template needs a value that the policy filtered out, interactive mode
asks for it again. In non-interactive mode (``no_input=True``) Cookiecutter
raises ``ReplayValuesMissingException`` listing the missing variables instead of
silently substituting the template default; supply those variables through
``extra_context`` to proceed. A replay file written before this option existed
is also cleaned on the next save, and its ``_cookiecutter`` copy is filtered
too.
