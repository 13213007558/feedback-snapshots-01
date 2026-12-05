# Sessions

```{currentmodule} flask_sqlalchemy_lite
```

A SQLAlchemy {class}`~sqlalchemy.orm.sessionmaker` is created when
{meth}`.SQLAlchemy.init_app` is called. Both sync and async sessionmakers
are created regardless of if any sync or async engines are defined.


## Default Options

Default session options can be passed as the `session_options` parameter when
creating the {class}`.SQLAlchemy` instance. This applies to both sync and async
sessions. You can call each sessionmaker's `configure` method if you need
different options for each.


## Session Management

Most use cases will use one session, and tie it to the lifetime of each request.
Use {attr}`db.session <.SQLAlchemy.session>` for this. It will return the same
session throughout a request, then close it when the request ends. SQLAlchemy
will rollback any uncomitted state in the session when it is closed.

You can also create other sessions besides the default. Calling
{meth}`db.get_session(name) <.SQLAlchemy.get_session>` will create separate
sessions that are also closed at the end of the request.

The sessions are closed when the application context is torn down. This happens
for each request, but also at the end of CLI commands, and for manual
`with app.app_context()` blocks.


### Manual Sessions

You can also use {attr}`db.sessionmaker <.SQLAlchemy.sessionmaker>` directly to
create sessions. These will not be closed automatically at the end of requests,
so you'll need to manage them manually. An easy way to do that is using a `with`
block.

```python
with db.sessionmaker() as session:
    ...
```


### Explicit Borrowing

Sometimes a session needs to outlive the block that created it, such as a
maintenance tool handing it to a callback that runs later. Use
{meth}`db.borrow_session(name) <.SQLAlchemy.borrow_session>` for this instead of
holding an unclosed {attr}`db.session` or {attr}`db.sessionmaker` result.

A borrowed session is a normal SQLAlchemy session while the exact application
context that borrowed it is still active. It remembers that context, so an old
reference cannot execute in a different application context, even one for the
same app. Use {meth}`~sqlalchemy.orm.Session.close` to release the borrow, or
let it be released automatically when the borrowing context ends. After either
event, the old reference raises {class}`.BorrowedSessionError` before any SQL is
sent; it will not quietly begin a new transaction or open a new connection.

```python
with app.app_context():
    borrowed = db.borrow_session()
    run_later(borrowed)  # may run in another context, or after this one ended

# In the callback, only use it while its original context is still active.
```

A borrow is cached by name within its application context, so repeated calls
return the same session. This is separate from `db.session` and
`db.get_session`, which remain tied to the context cache and teardown.

The normal {attr}`db.sessionmaker <.SQLAlchemy.sessionmaker>` is not changed by
borrowing. Sessions created and closed through it keep SQLAlchemy's usual
semantics, including being reusable after `close`.


### Async

SQLAlchemy warns that the async sessions it provides are _not_ safe to be used
across concurrent tasks. For example, the same session should not be passed to
multiple tasks when using `asyncio.gather`. Either use
{meth}`db.get_async_session(name) <.SQLAlchemy.get_async_session>` with a unique
name for each task, or use
{attr}`db.async_sessionmaker <.SQLAlchemy.async_sessionmaker>` to manage session
lifetimes manually. The latter is what SQLAlchemy recommends.


## Multiple Binds

If the `"default"` engine key is defined when initializing the extension, it
will be set as the default bind for sessions. This is optional, but if you don't
configure it up front, you'll want to call `db.sessionmaker.configure(bind=...)`
later to set the default bind, or otherwise specify a bind for each query.

SQLAlchemy supports using different engines when querying different tables or
models. This requires specifying a mapping from a model, base class, or table to
an engine object. When using the extension, you can set this up generically
in `session_options` by mapping to names instead of engine objects. During
initialization, the extension will substitute each name for the configured
engine. You can also call `db.sessionmaker.configure(binds=...)` after the fact
and pass the engines using {meth}`~.SQLAlchemy.get_engine` yourself.

```python
db = SQLAlchemy(session_options={"binds": {
    User: "auth",
    Role: "auth",
    ExternalBase: "external",
}})
```
