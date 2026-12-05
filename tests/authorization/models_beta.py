from tortoise import fields
from tortoise.models import Model


class AuthorizedItem(Model):
    id = fields.IntField(primary_key=True)
    name = fields.TextField()

    class Meta:
        app = "beta_app"
        default_connection = "beta"
