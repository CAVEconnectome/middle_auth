"""Remove SCIM identity fields when moving staging off vSCIM20."""

from alembic import op

revision = "b8f3c04d927a"
down_revision = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("user", "group", "dataset"):
        for column in ("scim_id", "external_id"):
            op.drop_index(f"ix_{table}_{column}", table_name=table)
            op.drop_column(table, column)


def downgrade():
    raise RuntimeError("SCIM identity data cannot be restored; restore the pre-upgrade backup.")
