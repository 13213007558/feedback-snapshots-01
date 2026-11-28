``--clear`` and ``--reset-app-data`` now only take effect when passed explicitly on the command line: values from
the ``VIRTUALENV_CLEAR``/``VIRTUALENV_RESET_APP_DATA`` environment variables or the configuration file are ignored
with a warning, so an inherited environment can no longer trigger deletion of the destination directory or the app
data cache. Options can declare the sources they accept through the new ``approved_sources`` keyword of the
configuration parser (available to plugin options too); options without it keep the existing precedence of command
line over environment variable over configuration file.
