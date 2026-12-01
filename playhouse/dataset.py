import base64
import csv
import datetime
import json
import operator
import uuid
from decimal import Decimal
from functools import reduce
from urllib.parse import urlparse

from peewee import *
from peewee import _StringField
from playhouse.db_url import connect
from playhouse.migrate import migrate
from playhouse.migrate import SchemaMigrator
from playhouse.reflection import Introspector


class Scope(object):
    """
    Declare the subset of a database that may be exposed externally.

    A scope is keyed by the real table name and lists the column names that
    are allowed to appear in an external catalog, together with the foreign
    keys whose relationships may be traversed. The introspector always reads
    the full structure; the scope is applied on top of the reflected models
    so that internal and external views of the same database share one
    source of truth while only the agreed columns and relations are exposed.
    """
    def __init__(self, columns, relations=None):
        # Mapping of table name -> set of allowed column names.
        self._columns = self._normalize(columns)
        # Mapping of (table, fk column) -> destination table.
        self._relations = {}
        if relations is not None:
            for table, fks in relations.items():
                for entry in fks:
                    if isinstance(entry, (tuple, list)):
                        column, dest = entry
                    else:
                        column, dest = entry, None
                    self._relations[(self._key(table),
                                     self._key(column))] = (
                        self._key(dest) if dest is not None else None)

    @staticmethod
    def _key(value):
        return value.lower() if isinstance(value, str) else value

    @classmethod
    def _normalize(cls, mapping):
        normalized = {}
        if mapping:
            for table, columns in mapping.items():
                normalized[cls._key(table)] = set(
                    cls._key(column) for column in columns)
        return normalized

    @property
    def tables(self):
        return set(self._columns)

    def has_table(self, table):
        return self._key(table) in self._columns

    def allowed_columns(self, table):
        return self._columns.get(self._key(table), set())

    def has_column(self, table, column):
        return self._key(column) in self.allowed_columns(table)

    def has_relation(self, table, column, dest_table=None):
        key = (self._key(table), self._key(column))
        if key not in self._relations:
            return False
        allowed_dest = self._relations[key]
        if allowed_dest is None or dest_table is None:
            return True
        return self._key(dest_table) == allowed_dest

    def public_relations(self, table):
        table_key = self._key(table)
        return [(column, dest) for (source, column), dest
                in self._relations.items() if source == table_key]


class DataSet(object):
    def __init__(self, url, include_views=False, scope=None, **kwargs):
        if isinstance(url, Database):
            self._database = url
            self._database_path = self._database.database
        else:
            parse_result = urlparse(url)
            self._database_path = parse_result.path[1:]

            # Connect to the database.
            self._database = connect(url)

        # Open a connection if one does not already exist.
        self._database.connect(reuse_if_open=True)

        # Introspect the database and generate models. The full, unconstrained
        # reflection is always retained for internal use; when a scope is
        # given it produces a separate, constrained set of models.
        self._introspector = Introspector.from_database(self._database)
        self._include_views = include_views
        self._scope = scope
        self._model_kwargs = kwargs
        self._models = self._introspector.generate_models(
            skip_invalid=True,
            literal_column_names=True,
            include_views=self._include_views,
            **self._model_kwargs)
        self._scoped_models = {}
        self._migrator = SchemaMigrator.from_database(self._database)

        class BaseModel(Model):
            class Meta:
                database = self._database
        self._base_model = BaseModel
        self._export_formats = self.get_export_formats()
        self._import_formats = self.get_import_formats()

    def __repr__(self):
        return '<DataSet: %s>' % self._database_path

    def get_export_formats(self):
        return {
            'csv': CSVExporter,
            'json': JSONExporter,
            'tsv': TSVExporter}

    def get_import_formats(self):
        return {
            'csv': CSVImporter,
            'json': JSONImporter,
            'tsv': TSVImporter}

    def __getitem__(self, table):
        if table not in self._models and table in self.tables:
            self.update_cache(table)
        return Table(self, table, self._get_model(table))

    @property
    def tables(self):
        tables = self._database.get_tables()
        if self._include_views:
            tables += self.views
        if self._scope is not None:
            tables = [table for table in tables
                      if self._scope.has_table(table)]
        return tables

    @property
    def scope(self):
        return self._scope

    @property
    def views(self):
        return [v.name for v in self._database.get_views()]

    def __contains__(self, table):
        return table in self.tables

    def connect(self, reuse_if_open=False):
        self._database.connect(reuse_if_open=reuse_if_open)

    def close(self):
        self._database.close()

    def update_cache(self, table=None):
        if table:
            dependencies = [table]
            if table in self._models:
                model_class = self._models[table]
                dependencies.extend([
                    related._meta.table_name for _, related, _ in
                    model_class._meta.model_graph()])
            else:
                dependencies.extend(self.get_table_dependencies(table))
        else:
            dependencies = None  # Update all tables.
            self._models = {}
            self._scoped_models = {}
        updated = self._introspector.generate_models(
            skip_invalid=True,
            table_names=dependencies,
            literal_column_names=True,
            include_views=self._include_views,
            **self._model_kwargs)
        self._models.update(updated)
        # A migration may keep the table name while changing the foreign-key
        # target, so constrained views cannot reuse previously built models.
        for refreshed in updated:
            self._scoped_models.pop(refreshed, None)

    def get_table_dependencies(self, table):
        stack = [table]
        accum = []
        seen = set()
        while stack:
            table = stack.pop()
            for fk_meta in self._database.get_foreign_keys(table):
                dest = fk_meta.dest_table
                if dest not in seen:
                    seen.add(dest)
                    stack.append(dest)
                    accum.append(dest)
        return accum

    def _get_model(self, table):
        if self._scope is None:
            return self._models.get(table)
        if not self._scope.has_table(table):
            raise PermissionError(
                'Table "%s" is not exposed by this scope.' % table)
        if table not in self._scoped_models:
            self._scoped_models[table] = self._build_scoped_model(table)
        return self._scoped_models[table]

    def _build_scoped_model(self, table):
        allowed_tables = [name for name in self._models
                          if self._scope.has_table(name)]
        pending_fks = []

        def build(name):
            if name in self._scoped_models:
                return self._scoped_models[name]

            source = self._models[name]
            attrs = {}
            for field in source._meta.sorted_fields:
                if not self._scope.has_column(name, field.name):
                    continue
                if isinstance(field, ForeignKeyField):
                    dest_table = field.rel_model._meta.table_name
                    if self._scope.has_relation(name, field.name,
                                                dest_table):
                        # Placeholder scalar while all models are being built;
                        # replaced by a real foreign key in the second pass.
                        placeholder = self._demote_foreign_key(field)
                        pending_fks.append((name, field, dest_table))
                        attrs[field.name] = placeholder
                        continue
                    # Relation is not public: keep the stored scalar column
                    # readable, but expose no model graph edge.
                    attrs[field.name] = self._demote_foreign_key(field)
                else:
                    attrs[field.name] = field.clone()

            class Meta:
                table_name = name
                database = self._database

            source_meta = source._meta
            if source_meta.composite_key:
                scoped_pk_names = source_meta.primary_key.field_names
            elif source_meta.primary_key:
                scoped_pk_names = [source_meta.primary_key.name]
            else:
                scoped_pk_names = []
            if scoped_pk_names and not all(
                    self._scope.has_column(name, pk_name)
                    for pk_name in scoped_pk_names):
                # Primary key column(s) are hidden, so declare no key instead
                # of synthesizing an auto-incrementing id.
                Meta.primary_key = False

            model_class = type(
                str(name),
                (self._base_model,),
                {'Meta': Meta, **attrs})
            self._scoped_models[name] = model_class
            return model_class

        # Build every exposed table up-front so foreign keys can always point
        # at an existing constrained model, regardless of build order.
        for name in allowed_tables:
            build(name)

        for source_name, original_fk, dest_table in pending_fks:
            source_model = self._scoped_models[source_name]
            destination = (source_model if dest_table == source_name
                           else self._scoped_models[dest_table])
            rel_field = original_fk.rel_field
            if isinstance(rel_field, str):
                rel_field = destination._meta.fields[rel_field]
            elif rel_field is None:
                rel_field = destination._meta.primary_key
            foreign_key = ForeignKeyField(
                destination,
                field=rel_field,
                backref='+',
                column_name=original_fk.column_name,
                null=original_fk.null,
                on_delete=original_fk.on_delete,
                on_update=original_fk.on_update)
            source_model._meta.add_field(original_fk.name, foreign_key)

        return self._scoped_models[table]

    @staticmethod
    def _demote_foreign_key(field):
        rel_field = field.rel_field
        if isinstance(rel_field, str):
            scalar_class = IntegerField
        else:
            scalar_class = type(rel_field)
            if isinstance(rel_field, AutoField):
                scalar_class = IntegerField
            elif isinstance(rel_field, BigAutoField):
                scalar_class = BigIntegerField
        return scalar_class(
            column_name=field.column_name,
            null=field.null,
            index=False)

    def public_relations(self, table):
        """Return the (fk column, destination table) pairs exposed for table.

        The agreed scope is intersected with the live reflection, so a
        migration that repointed a foreign key cannot leave a stale
        relationship on display after the model cache is refreshed.
        """
        model_class = self._models.get(table)
        if model_class is None:
            return []
        actual = {}
        for field in model_class._meta.sorted_fields:
            if isinstance(field, ForeignKeyField):
                actual[field.name] = field.rel_model._meta.table_name
        if self._scope is None:
            return sorted(actual.items())
        return sorted(
            (column, dest_table)
            for column, dest_table in actual.items()
            if self._scope.has_relation(table, column, dest_table))

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self._database.is_closed():
            self.close()

    def query(self, sql, params=None):
        return self._database.execute_sql(sql, params)

    def transaction(self):
        return self._database.atomic()

    def _check_arguments(self, filename, file_obj, format, format_dict):
        if filename and file_obj:
            raise ValueError('file is over-specified. Please use either '
                             'filename or file_obj, but not both.')
        if not filename and not file_obj:
            raise ValueError('A filename or file-like object must be '
                             'specified.')
        if format not in format_dict:
            valid_formats = ', '.join(sorted(format_dict.keys()))
            raise ValueError('Unsupported format "%s". Use one of %s.' % (
                format, valid_formats))

    def freeze(self, query, format='csv', filename=None, file_obj=None,
               encoding='utf8', iso8601_datetimes=False, base64_bytes=False,
               **kwargs):
        self._check_arguments(filename, file_obj, format, self._export_formats)
        if filename:
            file_obj = open(filename, 'w', encoding=encoding)

        exporter = self._export_formats[format](
            query,
            iso8601_datetimes=iso8601_datetimes,
            base64_bytes=base64_bytes)

        exporter.export(file_obj, **kwargs)

        if filename:
            file_obj.close()

    def thaw(self, table, format='csv', filename=None, file_obj=None,
             strict=False, encoding='utf8', iso8601_datetimes=False,
             base64_bytes=False, **kwargs):
        self._check_arguments(filename, file_obj, format, self._import_formats)
        if filename:
            file_obj = open(filename, 'r', encoding=encoding)

        importer = self._import_formats[format](
            self[table],
            strict=strict,
            iso8601_datetimes=iso8601_datetimes,
            base64_bytes=base64_bytes)

        count = importer.load(file_obj, **kwargs)

        if filename:
            file_obj.close()

        return count


class Table(object):
    def __init__(self, dataset, name, model_class):
        self.dataset = dataset
        self.name = name
        if model_class is None:
            if dataset._scope is not None and not dataset._scope.has_table(
                    name):
                raise PermissionError(
                    'Table "%s" is not exposed by this scope.' % name)
            model_class = self._create_model()
            model_class.create_table()
            self.dataset._models[name] = model_class

    @property
    def model_class(self):
        return self.dataset._get_model(self.name)

    def __repr__(self):
        return '<Table: %s>' % self.name

    def __len__(self):
        return self.find().count()

    def __iter__(self):
        return iter(self.find().iterator())

    def _create_model(self):
        class Meta:
            table_name = self.name
        return type(
            str(self.name),
            (self.dataset._base_model,),
            {'Meta': Meta})

    @property
    def relations(self):
        return self.dataset.public_relations(self.name)

    def create_index(self, columns, unique=False):
        index = ModelIndex(self.model_class, columns, unique=unique)
        self.model_class.add_index(index)
        self.dataset._database.execute(index)

    def _guess_field_type(self, value):
        if isinstance(value, str):
            return TextField
        if isinstance(value, (datetime.date, datetime.datetime)):
            return DateTimeField
        elif value is True or value is False:
            return BooleanField
        elif isinstance(value, int):
            return IntegerField
        elif isinstance(value, float):
            return FloatField
        elif isinstance(value, Decimal):
            return DecimalField
        return TextField

    @property
    def columns(self):
        return [f.name for f in self.model_class._meta.sorted_fields]

    def _migrate_new_columns(self, data):
        new_keys = set(data) - set(self.model_class._meta.fields)
        new_keys -= set(self.model_class._meta.columns)
        if new_keys:
            operations = []
            for key in new_keys:
                field_class = self._guess_field_type(data[key])
                field = field_class(null=True)
                operations.append(
                    self.dataset._migrator.add_column(self.name, key, field))
                field.bind(self.model_class, key)

            migrate(*operations)

            self.dataset.update_cache(self.name)

    def __getitem__(self, item):
        try:
            return self.model_class[item]
        except self.model_class.DoesNotExist:
            pass

    def __setitem__(self, item, value):
        if not isinstance(value, dict):
            raise ValueError('Table.__setitem__() value must be a dict')

        pk = self.model_class._meta.primary_key
        value[pk.name] = item

        try:
            with self.dataset.transaction() as txn:
                self.insert(**value)
        except IntegrityError:
            self.dataset.update_cache(self.name)
            self.update(columns=[pk.name], **value)

    def __delitem__(self, item):
        del self.model_class[item]

    def insert(self, **data):
        self._migrate_new_columns(data)
        return self.model_class.insert(**data).execute()

    def _apply_where(self, query, filters, conjunction=None):
        conjunction = conjunction or operator.and_
        if filters:
            expressions = [
                (self.model_class._meta.fields[column] == value)
                for column, value in filters.items()]
            query = query.where(reduce(conjunction, expressions))
        return query

    def update(self, columns=None, conjunction=None, **data):
        self._migrate_new_columns(data)
        filters = {}
        if columns:
            for column in columns:
                filters[column] = data.pop(column)

        return self._apply_where(
            self.model_class.update(**data),
            filters,
            conjunction).execute()

    def _query(self, **query):
        return self._apply_where(self.model_class.select(), query)

    def find(self, **query):
        return self._query(**query).dicts()

    def find_one(self, **query):
        return self.find(**query).get_or_none()

    def all(self):
        return self.find()

    def delete(self, **query):
        return self._apply_where(self.model_class.delete(), query).execute()

    def freeze(self, *args, **kwargs):
        return self.dataset.freeze(self.all(), *args, **kwargs)

    def thaw(self, *args, **kwargs):
        return self.dataset.thaw(self.name, *args, **kwargs)


class Exporter(object):
    def __init__(self, query, iso8601_datetimes=False, base64_bytes=False):
        self.query = query
        self.iso8601_datetimes = iso8601_datetimes
        self.base64_bytes = base64_bytes

    def _export_value(self, value):
        if isinstance(value, _datetime_types):
            return value.isoformat() if self.iso8601_datetimes else str(value)
        elif isinstance(value, (Decimal, uuid.UUID)):
            return str(value)
        elif isinstance(value, bytes):
            if self.base64_bytes:
                return base64.urlsafe_b64encode(value).decode('utf8')
            return value.hex()
        return value

    def export(self, file_obj):
        raise NotImplementedError


_datetime_types = (datetime.datetime, datetime.date, datetime.time)


class JSONExporter(Exporter):
    def _make_default(self):
        def default(o):
            value = self._export_value(o)
            if value is o:
                raise TypeError('Unable to serialize %r as JSON' % o)
            return value
        return default

    def export(self, file_obj, **kwargs):
        json.dump(
            list(self.query),
            file_obj,
            default=self._make_default(),
            **kwargs)


class CSVExporter(Exporter):
    def export(self, file_obj, header=True, **kwargs):
        writer = csv.writer(file_obj, **kwargs)
        tuples = self.query.tuples().execute()
        tuples.initialize()
        if header and getattr(tuples, 'columns', None):
            writer.writerow(tuples.columns)
        for row in tuples:
            writer.writerow([self._export_value(value) for value in row])


class TSVExporter(CSVExporter):
    def export(self, file_obj, header=True, **kwargs):
        kwargs.setdefault('delimiter', '\t')
        return super(TSVExporter, self).export(file_obj, header, **kwargs)


class Importer(object):
    def __init__(self, table, strict=False, iso8601_datetimes=False,
                 base64_bytes=False):
        self.table = table
        self.strict = strict
        self.iso8601_datetimes = iso8601_datetimes
        self.base64_bytes = base64_bytes

        model = self.table.model_class
        self.columns = dict(model._meta.columns)
        self.columns.update(model._meta.fields)

    def _import_value(self, field, value):
        if value is None:
            return value
        if isinstance(field, DateTimeField) and self.iso8601_datetimes:
            value = datetime.datetime.fromisoformat(value)
        elif isinstance(field, DateField) and self.iso8601_datetimes:
            value = datetime.date.fromisoformat(value)
        elif isinstance(field, BlobField):
            if self.base64_bytes:
                value = base64.urlsafe_b64decode(value.encode('utf8'))
            else:
                value = bytes.fromhex(value)
        return field.python_value(value)

    def load(self, file_obj):
        raise NotImplementedError


class JSONImporter(Importer):
    def load(self, file_obj, **kwargs):
        data = json.load(file_obj, **kwargs)
        count = 0

        for row in data:
            obj = {}
            for key in row:
                field = self.columns.get(key)
                if field is not None:
                    obj[key] = self._import_value(field, row[key])
                elif not self.strict:
                    obj[key] = row[key]

            if obj:
                self.table.insert(**obj)
                count += 1

        return count


class CSVImporter(Importer):
    def load(self, file_obj, header=True, **kwargs):
        count = 0
        reader = (row for row in csv.reader(file_obj, **kwargs) if row)

        header_fields = []
        if header:
            try:
                header_keys = next(reader)
            except StopIteration:
                return count

            for idx, key in enumerate(header_keys):
                if key in self.columns or not self.strict:
                    header_fields.append((idx, key, self.columns.get(key)))
        else:
            fields = self.table.model_class._meta.sorted_fields
            for idx, field in enumerate(fields):
                header_fields.append((idx, field.name, field))

        if not header_fields:
            return count

        for row in reader:
            obj = {}
            for idx, name, field in header_fields:
                value = row[idx]
                if field is None:
                    obj[name] = value
                    continue

                # CSV has no null, treat empty as NULL for non-text fields.
                if value == '' and not isinstance(field, _StringField):
                    value = None
                elif isinstance(field, BooleanField):
                    value = value.lower() in ('1', 't', 'true', 'y', 'yes')
                obj[field.name] = self._import_value(field, value)

            self.table.insert(**obj)
            count += 1

        return count


class TSVImporter(CSVImporter):
    def load(self, file_obj, header=True, **kwargs):
        kwargs.setdefault('delimiter', '\t')
        return super(TSVImporter, self).load(file_obj, header, **kwargs)
