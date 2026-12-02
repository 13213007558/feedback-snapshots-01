``AstroidManager.new_session()`` creates an isolated analysis session with
private module and spec caches and a private transform registry. The manager
that builds a module is carried on the module and used when resolving its
imports, so plugin selection and cached trees propagate from source
construction through dependency resolution without leaking between sessions
or into the global ``AstroidManager`` registration. Sessions can select the
built-in brains (all, a named subset, or none) and swap their transform
visitor with ``AstroidManager.replace_transform_visitor()`` to refresh a
single session's plugin state. The Borg ``AstroidManager()`` /
``astroid.MANAGER`` behavior and the public registration entry are unchanged.

Refs #3483
