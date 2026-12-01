from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json as json_module
import re
from urllib.parse import unquote, urldefrag, urljoin

from .defaults import DefaultTracker
from .exceptions import JsonSchemaValueException, JsonSchemaValuesException, JsonSchemaDefinitionException
from .indent import indent
from .ref_resolver import DATA_KEYWORDS, RefResolver, normalize

# Both mean "this subschema did not match": a subschema behind a $ref becomes its own
# function, which reports through JsonSchemaValuesException while errors are collected.
VALIDATION_EXCEPTIONS = '(JsonSchemaValueException, JsonSchemaValuesException)'


def enforce_list(variable):
    if isinstance(variable, list):
        return variable
    return [variable]


def path_token(value):
    """Render one schema location token in the slash-separated report form."""
    return str(value).replace('~', '~0').replace('/', '~1')


def schema_identity(definition):
    """A stable label for a schema document used in default provenance.

    An explicit ``$id`` is the natural label.  Historical schema versions
    without one are identified by a digest of their content, so structurally
    equal values can still be traced to the schema that produced them.
    """
    if isinstance(definition, dict):
        for key in ('$id', 'id'):
            value = definition.get(key)
            if isinstance(value, str) and value:
                return value
    payload = json_module.dumps(definition, sort_keys=True, default=repr).encode('utf-8')
    return 'sha256:' + hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class DefaultSite:
    """Location of the schema node that generated defaults belong to."""

    tokens: tuple = ()
    schema: str | None = None


DEFAULT_SITE = DefaultSite()


def child_site(site, tokens=(), schema=None):
    """Derive the location of a nested schema node from its parent."""
    return DefaultSite(
        tokens=site.tokens + tuple(tokens),
        schema=site.schema if schema is None else schema,
    )


def ref_site(ref, resolution_scope, fallback_schema):
    """Location of a ``$ref`` target, derived from its URI fragment."""
    absolute = urljoin(resolution_scope, ref)
    uri, fragment = urldefrag(absolute)
    tokens = tuple(
        unquote(part).replace('~1', '/').replace('~0', '~')
        for part in fragment.lstrip('/').split('/')
        if part
    )
    return DefaultSite(tokens=tokens, schema=normalize(uri) if uri else fallback_schema)


# pylint: disable=too-many-instance-attributes,too-many-public-methods
class CodeGenerator:
    """
    This class is not supposed to be used directly. Anything
    inside of this class can be changed without noticing.

    This class generates code of validation function from JSON
    schema object as string. Example:

    .. code-block:: python

        CodeGenerator(json_schema_definition).func_code
    """

    INDENT = 4  # spaces

    def __init__(self, definition, resolver=None, detailed_exceptions=True, fast_fail=True):
        self._code = []
        self._compile_regexps = {}
        self._custom_formats = {}
        self._detailed_exceptions = detailed_exceptions
        self._fast_fail = fast_fail

        # Any extra library should be here to be imported only once.
        # Lines are imports to be printed in the file and objects
        # key-value pair to pass to compile function directly.
        self._extra_imports_lines = [
            "from decimal import Decimal",
        ]
        self._extra_imports_objects = {
            "Decimal": Decimal,
        }

        self._variables = {}
        self._scope_stack = []
        self._scope_counter = 0
        self._last_closed_scope = None
        self._indent = 0
        self._indent_last_line = None
        self._variable = None
        self._variable_name = None
        self._root_definition = definition
        self._definition = None
        self._default_site = DEFAULT_SITE
        self._transaction_counter = 0
        self._defaults_enabled = False
        self._root_schema = schema_identity(definition)
        self._use_default = True

        # map schema URIs to validation function names for functions
        # that are not yet generated, but need to be generated
        self._needed_validation_functions = {}
        # schema locations of those referenced functions, for default provenance
        self._function_sites = {}
        # validation function names that are already done
        self._validation_functions_done = set()

        if resolver is None:
            resolver = RefResolver.from_schema(definition, store={})
        self._resolver = resolver

        # add main function to `self._needed_validation_functions`
        self._needed_validation_functions[self._resolver.get_uri()] = self._resolver.get_scope_name()

        self._json_keywords_to_function = OrderedDict()

    @property
    def func_code(self):
        """
        Returns generated code of whole validation function as string.
        """
        self._generate_func_code()

        return '\n'.join(self._code)

    @property
    def global_state(self):
        """
        Returns global variables for generating function from ``func_code``. Includes
        compiled regular expressions and imports, so it does not have to do it every
        time when validation function is called.
        """
        self._generate_func_code()

        return dict(
            **self._extra_imports_objects,
            REGEX_PATTERNS=self._compile_regexps,
            re=re,
            JsonSchemaValueException=JsonSchemaValueException,
            JsonSchemaValuesException=JsonSchemaValuesException,
            DefaultTracker=DefaultTracker,
        )

    @property
    def global_state_code(self):
        """
        Returns global variables for generating function from ``func_code`` as code.
        Includes compiled regular expressions and imports.
        """
        self._generate_func_code()

        if not self._compile_regexps:
            return '\n'.join(self._extra_imports_lines + [
                'from fastjsonschema import JsonSchemaValueException, JsonSchemaValuesException',
                'from fastjsonschema.defaults import DefaultTracker, provenance_report',
                '',
                '',
            ])
        return '\n'.join(self._extra_imports_lines + [
            'import re',
            'from fastjsonschema import JsonSchemaValueException, JsonSchemaValuesException',
            'from fastjsonschema.defaults import DefaultTracker, provenance_report',
            '',
            '',
            'REGEX_PATTERNS = ' + serialize_regexes(self._compile_regexps),
            '',
        ])


    def _generate_func_code(self):
        if not self._code:
            self.generate_func_code()

    def generate_func_code(self):
        """
        Creates base code of validation function and calls helper
        for creating code by definition.
        """
        self.l('NoneType = type(None)')
        # Generate parts that are referenced and not yet generated
        while self._needed_validation_functions:
            # During generation of validation function, could be needed to generate
            # new one that is added again to `_needed_validation_functions`.
            # Therefore usage of while instead of for loop.
            uri, name = self._needed_validation_functions.popitem()
            self.generate_validation_function(uri, name)

    def generate_validation_function(self, uri, name):
        """
        Generate validation function for given uri with given name
        """
        self._validation_functions_done.add(uri)
        self.l('')
        with self._resolver.resolving(uri) as definition:
            site = self._function_sites.pop(uri, DefaultSite((), self._root_schema))
            with self.l('def {}(data, custom_formats={{}}, name_prefix=None, defaults=None):', name):
                if self._defaults_enabled:
                    self.l('if defaults is None: defaults = DefaultTracker()')
                self.l('_defaults_mark = defaults.enter() if defaults is not None else None')
                if not self._fast_fail:
                    self.l('errors = []')
                with self.l('try:'):
                    code_len = len(self._code)
                    with self.default_site(site):
                        self.generate_func_code_block(
                            definition,
                            'data',
                            'data',
                            clear_variables=True,
                        )
                    if len(self._code) == code_len:
                        self.l('pass')
                    if not self._fast_fail:
                        self.l('if errors: raise JsonSchemaValuesException(errors)')
                with self.l('except {}:', VALIDATION_EXCEPTIONS):
                    self.l('if defaults is not None: defaults.leave(_defaults_mark, False)')
                    self.l('raise')
                with self.l('else:'):
                    self.l('if defaults is not None: defaults.leave(_defaults_mark, True)')
                self.l('return data')

    def generate_func_code_block(self, definition, variable, variable_name, clear_variables=False, root_site=None):
        """
        Creates validation rules for current definition.

        Returns the number of validation rules generated as code.
        """
        backup = self._definition, self._variable, self._variable_name, self._default_site
        self._definition, self._variable, self._variable_name = definition, variable, variable_name
        if root_site is not None:
            self._default_site = root_site
        if clear_variables:
            backup_variables = self._variables
            self._variables = {}

        count = self._generate_func_code_block(definition)

        self._definition, self._variable, self._variable_name, self._default_site = backup
        if clear_variables:
            self._variables = backup_variables

        return count

    @contextmanager
    def schema_location(self, *tokens, schema=None):
        """Track the schema location that nested generated rules belong to."""
        previous_site = self._default_site
        self._default_site = child_site(previous_site, tokens, schema)
        try:
            yield
        finally:
            self._default_site = previous_site

    @contextmanager
    def default_site(self, site):
        previous_site = self._default_site
        self._default_site = site
        try:
            yield
        finally:
            self._default_site = previous_site

    @contextmanager
    def trial_validation(self):
        """
        Subschemas of anyOf, oneOf, not, if, contains and propertyNames are only tried out.
        Their failure is control flow for the surrounding ``try``, not an error to report,
        so they have to raise even when ``fast_fail`` is off.
        """
        fast_fail, self._fast_fail = self._fast_fail, True
        try:
            yield
        finally:
            self._fast_fail = fast_fail

    @contextmanager
    def defaults_discard(self):
        """Run a trial whose defaults must never be committed, pass or fail.

        ``if`` conditions and the subschema of ``not`` only decide control
        flow.  Their annotations are not applied to the result.
        """
        if not self._defaults_enabled:
            yield
            return
        mark_name = 'defaults_mark{}'.format(self._transaction_counter)
        self._transaction_counter += 1
        self.l('{} = defaults.mark() if defaults is not None else None', mark_name)
        with self.l('try:', optimize=False):
            code_len = len(self._code)
            yield
            if len(self._code) == code_len:
                self.l('pass')
        with self.l('finally:'):
            self.l('if defaults is not None: defaults.rollback_to({})', mark_name)

    def default_mark(self):
        """Emit a rollback point before a trial and return its variable name."""
        if not self._defaults_enabled:
            return None
        mark_name = 'defaults_mark{}'.format(self._transaction_counter)
        self._transaction_counter += 1
        self.l('{} = defaults.mark() if defaults is not None else None', mark_name)
        return mark_name

    def rollback_line(self, mark_name):
        """Undo the defaults written since ``mark_name`` on the current path."""
        if mark_name:
            self.l('if defaults is not None: defaults.rollback_to({})', mark_name)

    @contextmanager
    def branch(self, label):
        """Mark rules as belonging to a conditional branch that was taken."""
        if not self._defaults_enabled:
            yield
            return
        mark_name = 'defaults_branch{}'.format(self._transaction_counter)
        self._transaction_counter += 1
        self.l('{} = defaults.push_branch({!r}) if defaults is not None else None', mark_name, label)
        with self.l('try:', optimize=False):
            code_len = len(self._code)
            yield
            if len(self._code) == code_len:
                self.l('pass')
        with self.l('finally:'):
            self.l('if defaults is not None: defaults.pop_branch({})', mark_name)

    def _rule_path(self, *extra):
        """Location of the current keyword in the schema, as ``/a/b/c``."""
        tokens = self._default_site.tokens + tuple(extra)
        return ''.join('/' + path_token(token) for token in tokens)

    def emit_default(self, value, *, key=None, append=False):
        """Write a default value through the tracker when one is in use.

        The path of a default in the validated document is resolved by the
        tracker from the container object itself, so this only records the
        schema rule that supplies the value.  Defaults are always offered, even
        when the field already has a value: input values are never overwritten,
        but a default from a started conditional branch may replace a value that
        an outer default placed there first.
        """
        if not self._defaults_enabled:
            return False
        rule = self._rule_path('default') if self._default_site.tokens else 'default'
        schema = self._default_site.schema or ''
        value_code = repr_default(value)
        container = self._variable
        if not self._defaults_enabled:
            if append:
                self.l('{variable}.append({value})', variable=container, value=value_code)
            else:
                self.l('{variable}[{key}] = {value}', variable=container, key=repr(key), value=value_code)
            return True
        if append:
            self.l(
                'defaults.append_default({container}, {value}, rule={rule}, schema={schema})',
                container=container, value=value_code, rule=repr(rule), schema=repr(schema),
            )
        else:
            self.l(
                'defaults.set_default({container}, {key}, {value}, rule={rule}, schema={schema})',
                container=container, key=repr(key), value=value_code, rule=repr(rule), schema=repr(schema),
            )
        return True

    def _generate_func_code_block(self, definition):
        if not isinstance(definition, dict):
            raise JsonSchemaDefinitionException("definition must be an object")
        if '$ref' in definition:
            # needed because ref overrides any sibling keywords
            return self.generate_ref()
        return self.run_generate_functions(definition)

    def run_generate_functions(self, definition):
        """Returns the number of generate functions that were executed."""
        count = 0
        for key, func in self._json_keywords_to_function.items():
            if key in definition:
                func()
                count += 1
        return count

    def generate_ref(self):
        """
        Ref can be link to remote or local definition.

        .. code-block:: python

            {'$ref': 'http://json-schema.org/draft-04/schema#'}
            {
                'properties': {
                    'foo': {'type': 'integer'},
                    'bar': {'$ref': '#/properties/foo'}
                }
            }
        """
        with self._resolver.in_scope(self._definition['$ref']):
            name = self._resolver.get_scope_name()
            uri = self._resolver.get_uri()
            if uri not in self._validation_functions_done:
                self._needed_validation_functions[uri] = name
                self._function_sites[uri] = ref_site(
                    self._definition['$ref'],
                    self._resolver.resolution_scope,
                    self._default_site.schema,
                )
            # call validation function
            assert self._variable_name.startswith("data")
            path = self._variable_name[4:]
            name_arg = '(name_prefix or "data") + "{}"'.format(path)
            if '{' in name_arg or '}' in name_arg:
                # Pass only the loop variables used in the path, because locals() copies all
                # local variables on each call.
                fields = [part.split('}', 1)[0] for part in path.replace('{{', '').split('{')[1:]]
                name_arg = name_arg + '.format(' + ', '.join(field + '=' + field for field in fields) + ')'
            defaults_arg = ', defaults=defaults' if self._defaults_enabled else ''
            if self._fast_fail:
                self.l('{}({variable}, custom_formats, {name_arg}{defaults})', name, name_arg=name_arg, defaults=defaults_arg)
            else:
                # The referenced function collects into its own list, so merge it into ours
                # instead of letting it abort the validation of the rest of the document.
                with self.l('try:', optimize=False):
                    self.l('{}({variable}, custom_formats, {name_arg}{defaults})', name, name_arg=name_arg, defaults=defaults_arg)
                with self.l('except JsonSchemaValuesException as e:'):
                    self.l('errors.extend(e.errors)')

    # pylint: disable=invalid-name
    @indent
    def l(self, line, *args, **kwds):
        """
        Short-cut of line. Used for inserting line. It's formated with parameters
        ``variable``, ``variable_name`` (as ``name`` for short-cut), all keys from
        current JSON schema ``definition`` and also passed arguments in ``args``
        and named ``kwds``.

        .. code-block:: python

            self.l('if {variable} not in {enum}: raise JsonSchemaValueException("Wrong!")')

        When you want to indent block, use it as context manager. For example:

        .. code-block:: python

            with self.l('if {variable} not in {enum}:'):
                self.l('raise JsonSchemaValueException("Wrong!")')
        """
        spaces = ' ' * self.INDENT * self._indent

        name = self._variable_name
        if name:
            # Add name_prefix to the name when it is being outputted.
            assert name.startswith('data')
            name = '" + (name_prefix or "data") + "' + name[4:]
            if '{' in name or '}' in name:
                name = name + '".format(**locals()) + "'

        context = dict(
            self._definition if self._definition and self._definition is not True else {},
            variable=self._variable,
            name=name,
            **kwds
        )
        line = line.format(*args, **context)
        line = line.replace('\n', '\\n').replace('\r', '\\r')
        self._code.append(spaces + line)
        return line

    def e(self, string):
        """
        Short-cut of escape. Used for inserting user values into a string message.

        .. code-block:: python

            self.l('raise JsonSchemaValueException("Variable: {}")', self.e(variable))
        """
        if isinstance(string, str):
            return string.encode('unicode_escape').decode('ascii').replace('"', '\\"')
        return str(string).replace('"', '\\"')

    def exc(self, msg, *args, append_to_msg=None, rule=None):
        """
        Short-cut for creating raising exception in the code.
        """
        definition = self._expand_refs(self._definition) if self._detailed_exceptions else self._definition
        definition_rule = self.e(definition.get(rule) if isinstance(definition, dict) else None)
        if not self._detailed_exceptions:
            if self._fast_fail:
                self.l('raise JsonSchemaValueException("'+msg+'")', *args, definition_rule=definition_rule)
            else:
                self.l('errors.append(JsonSchemaValueException("'+msg+'"))', *args, definition_rule=definition_rule)
            return

        arg = '"'+msg+'"'
        if append_to_msg:
            arg += ' + (' + append_to_msg + ')'
        # pylint: disable=line-too-long
        msg = (
            'raise JsonSchemaValueException('+arg+', value={variable}, name="{name}", definition={definition}, rule={rule})'
            if self._fast_fail else
            'errors.append(JsonSchemaValueException('+arg+', value={variable}, name="{name}", definition={definition}, rule={rule}))'
        )
        self.l(msg, *args, definition=repr_default(definition), rule=repr(rule), definition_rule=definition_rule)

    def _expand_refs(self, definition):
        if isinstance(definition, list):
            return [self._expand_refs(v) for v in definition]
        if not isinstance(definition, dict):
            return definition
        if "$ref" in definition and isinstance(definition["$ref"], str):
            with self._resolver.resolving(definition["$ref"]) as schema:
                return schema
        return {k: v if k in DATA_KEYWORDS else self._expand_refs(v) for k, v in definition.items()}

    def _is_variable_in_scope(self, variable_name):
        """
        Whether ``variable_name`` was already defined in a block enclosing the
        current one, and is therefore still bound here. A variable defined in a
        sibling block is not, because that block may not have been entered.
        """
        scope = self._variables.get(variable_name)
        if scope is None:
            return False
        return tuple(self._scope_stack[:len(scope)]) == scope

    def create_variable_with_length(self):
        """
        Append code for creating variable with length of that variable
        (for example length of list or dictionary) with name ``{variable}_len``.
        It can be called several times and always it's done only when that variable
        still does not exists.
        """
        variable_name = '{}_len'.format(self._variable)
        if self._is_variable_in_scope(variable_name):
            return
        self._variables[variable_name] = tuple(self._scope_stack)
        self.l('{variable}_len = len({variable})')

    def create_variable_keys(self):
        """
        Append code for creating variable with keys of that variable (dictionary)
        with a name ``{variable}_keys``. Similar to `create_variable_with_length`.
        """
        variable_name = '{}_keys'.format(self._variable)
        if self._is_variable_in_scope(variable_name):
            return
        self._variables[variable_name] = tuple(self._scope_stack)
        self.l('{variable}_keys = set({variable}.keys())')

    def create_variable_is_list(self):
        """
        Append code for creating variable with bool if it's instance of list
        with a name ``{variable}_is_list``. Similar to `create_variable_with_length`.
        """
        variable_name = '{}_is_list'.format(self._variable)
        if self._is_variable_in_scope(variable_name):
            return
        self._variables[variable_name] = tuple(self._scope_stack)
        self.l('{variable}_is_list = isinstance({variable}, (list, tuple))')

    def create_variable_is_dict(self):
        """
        Append code for creating variable with bool if it's instance of list
        with a name ``{variable}_is_dict``. Similar to `create_variable_with_length`.
        """
        variable_name = '{}_is_dict'.format(self._variable)
        if self._is_variable_in_scope(variable_name):
            return
        self._variables[variable_name] = tuple(self._scope_stack)
        self.l('{variable}_is_dict = isinstance({variable}, dict)')


def serialize_regexes(patterns_dict):
    # Unfortunately using `pprint.pformat` is causing errors
    # specially with big regexes
    regex_patterns = (
        repr(k) + ": " + repr_regex(v)
        for k, v in patterns_dict.items()
    )
    return '{\n    ' + ",\n    ".join(regex_patterns) + "\n}"


def repr_default(value):
    """
    Like ``repr``, but renders non-finite floats as valid Python source.

    ``repr(float('nan'))`` is ``'nan'``, which is not a name available in the
    generated code, so a schema default of NaN or infinity has to be written
    out as a ``float(...)`` call instead.
    """
    if isinstance(value, float) and (value != value or value in (float('inf'), float('-inf'))):
        return "float({!r})".format(str(value))
    if isinstance(value, list):
        return '[' + ', '.join(repr_default(item) for item in value) + ']'
    if isinstance(value, tuple):
        return '(' + ''.join(repr_default(item) + ', ' for item in value) + ')'
    if isinstance(value, dict):
        return '{' + ', '.join(
            '{}: {}'.format(repr_default(k), repr_default(v)) for k, v in value.items()
        ) + '}'
    return repr(value)


def repr_regex(regex):
    all_flags = ("A", "I", "DEBUG", "L", "M", "S", "X")
    flags = " | ".join(f"re.{f}" for f in all_flags if regex.flags & getattr(re, f))
    flags = ", " + flags if flags else ""
    return "re.compile({!r}{})".format(regex.pattern, flags)
