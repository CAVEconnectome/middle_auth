"""Mark anonymized accounts without removing their user IDs."""

import sqlalchemy as sa
from alembic import op

revision = "2c14d5790a36"
down_revision = "9451e1b711f4"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "user",
        sa.Column("deactivated", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade():
    op.drop_column("user", "deactivated")
