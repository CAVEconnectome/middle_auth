"""Mark anonymized accounts without removing their user IDs."""

import sqlalchemy as sa
from alembic import op

revision = "c5e7a194d2bf"
down_revision = "b8f3c04d927a"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "user",
        sa.Column("deactivated", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade():
    op.drop_column("user", "deactivated")
