"""auth session hardening (P0 batch 3b)

Revision ID: d4e8b2c6f301
Revises: c0f3a7b1e201
Create Date: 2026-11-03

Adds (all additive):
  users.token_version              INTEGER NOT NULL DEFAULT 0   JWT revocation (S12)
  users.remember_device_token_hash VARCHAR(64)                  hashed remember-device token (S13)
  users.totp_secret_enc            TEXT                         AES-GCM encrypted TOTP secret (S13)
  users.totp_pending_secret_enc    TEXT                         unverified new secret (S11)

Data: existing remember-device tokens are converted to their SHA-256 hash and
the plaintext column is cleared, so remembered devices keep working.
TOTP secrets are NOT encrypted here (the migration has no business holding
the application key); run scripts/p0_encrypt_totp_secrets.py after upgrade.
Until then the application reads the legacy plaintext column (dual-read).
"""
from alembic import op
import sqlalchemy as sa

revision = 'd4e8b2c6f301'
down_revision = 'c0f3a7b1e201'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('token_version', sa.Integer(), nullable=False,
                                     server_default=sa.text('0')))
    op.add_column('users', sa.Column('remember_device_token_hash', sa.String(length=64), nullable=True))
    op.add_column('users', sa.Column('totp_secret_enc', sa.Text(), nullable=True))
    op.add_column('users', sa.Column('totp_pending_secret_enc', sa.Text(), nullable=True))
    op.execute("""
        UPDATE users
        SET remember_device_token_hash = encode(sha256(convert_to(remember_device_token, 'UTF8')), 'hex'),
            remember_device_token = NULL
        WHERE remember_device_token IS NOT NULL
    """)


def downgrade() -> None:
    # Remembered devices are not restored (only hashes were kept).
    op.drop_column('users', 'totp_pending_secret_enc')
    op.drop_column('users', 'totp_secret_enc')
    op.drop_column('users', 'remember_device_token_hash')
    op.drop_column('users', 'token_version')
