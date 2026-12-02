"""Resource location helper for the probe subprocess script."""

import importlib.resources as resources

try:
    resources.files
except AttributeError:
    # Python 3.8 compatibility
    def _probe_script_path():
        return resources.path(__package__, "_probe_in_process.py")

else:

    def _probe_script_path():
        return resources.as_file(
            resources.files(__package__).joinpath("_probe_in_process.py")
        )
