"""VM estate scope: explicit "all estates" flag on users

Revision ID: c4e6a8b0d215
Revises: b3d5f7a9c104
Create Date: 2026-11-04

Security fix (Sweep 1, scope.py build_ctx fail-open): previously a user with
no user_estate_access rows saw every estate, so deleting the user's only
granted estate (FK cascade) silently widened access to all estates.

- users.vm_all_estates BOOLEAN NOT NULL DEFAULT true
- existing users WITH grant rows are set to false (restricted), so behaviour
  for every current user is unchanged; only a future loss of all grants now
  fails closed.
Downgrade drops the column (previous fail-open semantics return).
"""
from alembic import op
import sqlalchemy as sa

revision = 'c4e6a8b0d215'
down_revision = 'b3d5f7a9c104'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('vm_all_estates', sa.Boolean(), nullable=False,
                                     server_default=sa.text('true')))
    op.execute("UPDATE users SET vm_all_estates = false "
               "WHERE EXISTS (SELECT 1 FROM user_estate_access g WHERE g.user_id = users.id)")


def downgrade() -> None:
    op.drop_column('users', 'vm_all_estates')
