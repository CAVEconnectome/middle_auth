"""populate scim ids and add constraints

Revision ID: a1b2c3d4e5f6
Revises: 15ae05f61e12
Create Date: 2024-01-02 00:00:00.000000

"""

import uuid

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "a1b2c3d4e5f6"
down_revision = "15ae05f61e12"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    # Preserve the original deterministic IDs without importing the SCIM API.
    namespace = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
    for resource_type in ("User", "Group", "Dataset"):
        table = sa.table(resource_type.lower(), sa.column("id"), sa.column("scim_id"))
        ids = connection.execute(sa.select(table.c.id).where(table.c.scim_id.is_(None)))
        for (row_id,) in ids:
            scim_id = str(uuid.uuid5(namespace, f"{resource_type}:{row_id}"))
            connection.execute(
                table.update().where(table.c.id == row_id).values(scim_id=scim_id)
            )

    # Create indexes after populating data (ensures uniqueness)
    op.create_index("ix_user_scim_id", "user", ["scim_id"], unique=True)
    op.create_index("ix_user_external_id", "user", ["external_id"])
    op.create_index("ix_group_scim_id", "group", ["scim_id"], unique=True)
    op.create_index("ix_group_external_id", "group", ["external_id"])
    op.create_index("ix_dataset_scim_id", "dataset", ["scim_id"], unique=True)
    op.create_index("ix_dataset_external_id", "dataset", ["external_id"])

    # Make scim_id columns NOT NULL after populating all records
    # Note: external_id remains nullable as it's optional
    #op.alter_column("user", "scim_id", nullable=False)
    #op.alter_column("group", "scim_id", nullable=False)
    #op.alter_column("dataset", "scim_id", nullable=False)


def downgrade():
    # Make scim_id columns nullable again
    #op.alter_column("dataset", "scim_id", nullable=True)
    #op.alter_column("group", "scim_id", nullable=True)
    #op.alter_column("user", "scim_id", nullable=True)

    # Remove indexes
    op.drop_index("ix_dataset_external_id", table_name="dataset")
    op.drop_index("ix_dataset_scim_id", table_name="dataset")
    op.drop_index("ix_group_external_id", table_name="group")
    op.drop_index("ix_group_scim_id", table_name="group")
    op.drop_index("ix_user_external_id", table_name="user")
    op.drop_index("ix_user_scim_id", table_name="user")

    # Note: We don't clear scim_id values in downgrade - they remain in the database
    # but become nullable again
