"""index custody events for the sign-in throttle

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-13 18:10:00.000000

"""
from alembic import op


# revision identifiers, used by Alembic.
revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('custody_events', schema=None) as batch_op:
        batch_op.create_index('ix_custody_events_action_ip_time', ['action', 'ip_address', 'timestamp'], unique=False)


def downgrade():
    with op.batch_alter_table('custody_events', schema=None) as batch_op:
        batch_op.drop_index('ix_custody_events_action_ip_time')
