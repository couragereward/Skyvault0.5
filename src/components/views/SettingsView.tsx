import { AlertTriangle, KeyRound, Save, Trash2, UserCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatDateTime } from '../../lib/constants';
import type { ThemePreference, WorkspacePayload } from '../../types/skyvault';
import { StatusBadge } from '../StatusBadge';
import { ThemeSelector } from '../ThemeSelector';
import { TierLogo } from '../TierLogo';

interface SettingsViewProps {
  workspace: WorkspacePayload;
  themePreference: ThemePreference;
  activeTheme: 'light' | 'dark' | 'aura';
  onUpdateTheme: (theme: ThemePreference) => Promise<unknown>;
  onUpdateProfile: (payload: { full_name: string }) => Promise<unknown>;
  onChangePassword: (payload: { current_password: string; new_password: string }) => Promise<unknown>;
  onDeleteAccount: () => Promise<void>;
}

const THEME_METADATA: Record<
  'light' | 'dark' | 'aura',
  {
    name: string;
    modeLabel: string;
    description: string;
    swatches: Array<{ label: string; hex: string }>;
  }
> = {
  light: {
    name: 'Emerald Bloom',
    modeLabel: 'Light Mode',
    description: 'Soft pearl-white canvas with sage surfaces, crisp emerald actions, and deep forest typography.',
    swatches: [
      { label: 'Canvas', hex: '#F8FAF7' },
      { label: 'Surface', hex: '#E8F0E9' },
      { label: 'Accent', hex: '#059669' },
      { label: 'Highlight', hex: '#D1FAE5' },
    ],
  },
  dark: {
    name: 'Emerald Noir',
    modeLabel: 'Dark Mode',
    description: 'Deep forest-green canvas with rich emerald accents and soft lime highlights.',
    swatches: [
      { label: 'Canvas', hex: '#071C17' },
      { label: 'Surface', hex: '#142B25' },
      { label: 'Accent', hex: '#10B981' },
      { label: 'Highlight', hex: '#D9F99D' },
    ],
  },
  aura: {
    name: 'Emerald Aura',
    modeLabel: 'System Default',
    description: 'Independent signature palette blending Mist, Deep Jade navigation, Sage cards, Ocean Emerald buttons, and Muted Champagne accents.',
    swatches: [
      { label: 'Mist', hex: '#E5E9DC' },
      { label: 'Deep Jade', hex: '#123C38' },
      { label: 'Ocean Emerald', hex: '#2C7770' },
      { label: 'Sage', hex: '#B7C9AE' },
      { label: 'Champagne', hex: '#D5C59B' },
    ],
  },
};

export function SettingsView({
  workspace,
  themePreference,
  activeTheme,
  onUpdateTheme,
  onUpdateProfile,
  onChangePassword,
  onDeleteAccount,
}: SettingsViewProps) {
  const currentMeta = THEME_METADATA[activeTheme];
  const [fullNameDraft, setFullNameDraft] = useState(workspace.profile.full_name);
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileFeedback, setProfileFeedback] = useState<{
    tone: 'success' | 'error';
    text: string;
  } | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [passwordFeedback, setPasswordFeedback] = useState<{
    tone: 'success' | 'error';
    text: string;
  } | null>(null);

  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [confirmPhrase, setConfirmPhrase] = useState('');
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  useEffect(() => {
    setFullNameDraft(workspace.profile.full_name);
  }, [workspace.profile.full_name]);

  async function handleSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = fullNameDraft.trim();
    if (trimmed.length < 2) {
      setProfileFeedback({ tone: 'error', text: 'Full name must be at least 2 characters.' });
      return;
    }
    setProfileBusy(true);
    setProfileFeedback(null);
    try {
      await onUpdateProfile({ full_name: trimmed });
      setProfileFeedback({ tone: 'success', text: 'Profile display name saved across your account.' });
    } catch (err) {
      setProfileFeedback({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Unable to save profile',
      });
    } finally {
      setProfileBusy(false);
    }
  }

  async function handleSavePassword(e: React.FormEvent) {
    e.preventDefault();
    setPasswordFeedback(null);
    if (
      newPassword.length < 8 ||
      newPassword.length > 128 ||
      !/[a-zA-Z]/.test(newPassword) ||
      !/\d/.test(newPassword)
    ) {
      setPasswordFeedback({
        tone: 'error',
        text: 'New password must be 8–128 characters and include at least one letter and one number.',
      });
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setPasswordFeedback({ tone: 'error', text: 'New passwords do not match.' });
      return;
    }
    setPasswordBusy(true);
    try {
      await onChangePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      setPasswordFeedback({
        tone: 'success',
        text: 'Password updated successfully. Use your new password on your next sign-in.',
      });
    } catch (err) {
      setPasswordFeedback({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Unable to update password',
      });
    } finally {
      setPasswordBusy(false);
    }
  }

  async function handleConfirmDeleteAccount() {
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await onDeleteAccount();
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : 'Unable to delete account');
      setDeleteBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Unified Icon-Only Emerald Theme Selector */}
      <section className="sv-hero-card rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <h2 className="text-base font-semibold font-display text-[var(--sv-heading)]">
              Appearance — {currentMeta.name}
            </h2>
            <p className="text-xs text-[var(--sv-text-secondary)]">
              {currentMeta.modeLabel} · {currentMeta.description}
            </p>
          </div>

          <ThemeSelector
            value={themePreference}
            onChange={(theme) => void onUpdateTheme(theme)}
          />
        </div>

        <div className="pt-3 border-t border-[var(--sv-border)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs text-[var(--sv-text-secondary)]">
            <span className="font-medium text-[var(--sv-heading)]">Active Palette</span>
            <div className="flex items-center gap-2">
              {currentMeta.swatches.map((swatch) => (
                <div key={swatch.hex} className="inline-flex items-center gap-1.5">
                  <span
                    className="w-4 h-4 rounded border border-[var(--sv-border)]"
                    style={{ backgroundColor: swatch.hex }}
                    title={`${swatch.label} (${swatch.hex})`}
                  />
                  <span className="font-mono text-[11px]">{swatch.hex}</span>
                </div>
              ))}
            </div>
          </div>

          <span className="text-xs text-[var(--sv-text-secondary)]">
            Saved automatically across sessions
          </span>
        </div>
      </section>

      {/* Profile & Tier Overview */}
      <section className="sv-card rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <TierLogo planId={workspace.profile.plan_id} plans={workspace.plans} size="lg" />
          <div>
            <div className="text-base font-semibold font-display text-[var(--sv-heading)]">
              {workspace.profile.full_name}
            </div>
            <div className="text-xs text-[var(--sv-text-secondary)]">{workspace.profile.email}</div>
            <div className="text-xs text-[var(--sv-accent-link)] font-medium mt-1">
              User ID: <span className="font-mono">{workspace.profile.user_id}</span> · Role:{' '}
              <span className="uppercase font-semibold">{workspace.profile.role}</span> · Accounts:{' '}
              <span className="tabular-nums">
                {workspace.entitlements.connected_accounts_count}/{workspace.entitlements.max_cloud_accounts}
              </span>
            </div>
          </div>
        </div>
        <StatusBadge
          tone={workspace.mode === 'firebase' || workspace.mode === 'supabase' ? 'success' : 'warning'}
          label={
            workspace.mode === 'firebase'
              ? 'Cloud Firestore Connected'
              : workspace.mode === 'supabase'
                ? 'Live Supabase Connected'
                : 'Local Server Store Active'
          }
        />
      </section>

      {/* Account Profile & Password Management */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form onSubmit={handleSaveProfile} className="sv-card rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <UserCheck className="w-4 h-4 text-[var(--sv-accent-link)]" aria-hidden="true" />
            <h3 className="text-sm font-semibold font-display text-[var(--sv-heading)]">
              Account Profile Details
            </h3>
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <label htmlFor="settings-full-name" className="block font-medium mb-1">
                Full Name
              </label>
              <input
                id="settings-full-name"
                type="text"
                required
                minLength={2}
                value={fullNameDraft}
                onChange={(e) => setFullNameDraft(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)]"
              />
            </div>

            <div>
              <label htmlFor="settings-email" className="block font-medium mb-1">
                Registered Email Address
              </label>
              <input
                id="settings-email"
                type="email"
                readOnly
                value={workspace.profile.email}
                className="w-full px-3 py-2 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-bg)] text-sm text-[var(--sv-text-secondary)]"
              />
            </div>
          </div>

          {profileFeedback && (
            <div
              role="status"
              className={`rounded-lg border px-3 py-2 text-xs font-medium ${
                profileFeedback.tone === 'success'
                  ? 'border-[var(--sv-success-fill)]/30 bg-[var(--sv-success-bg)] text-[var(--sv-success)]'
                  : 'border-[var(--sv-error-fill)]/30 bg-[var(--sv-error-bg)] text-[var(--sv-error)]'
              }`}
            >
              {profileFeedback.text}
            </div>
          )}

          <button
            type="submit"
            disabled={profileBusy}
            className="sv-primary-btn inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold disabled:opacity-60"
          >
            <Save className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{profileBusy ? 'Saving...' : 'Save Profile'}</span>
          </button>
        </form>

        <form onSubmit={handleSavePassword} className="sv-card rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[var(--sv-accent-link)]" aria-hidden="true" />
            <h3 className="text-sm font-semibold font-display text-[var(--sv-heading)]">
              Change Password
            </h3>
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <label htmlFor="settings-current-password" className="block font-medium mb-1">
                Current Password
              </label>
              <input
                id="settings-current-password"
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                autoComplete="current-password"
                className="w-full px-3 py-2 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)]"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="settings-new-password" className="block font-medium mb-1">
                  New Password
                </label>
                <input
                  id="settings-new-password"
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full px-3 py-2 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)]"
                />
              </div>
              <div>
                <label htmlFor="settings-confirm-password" className="block font-medium mb-1">
                  Confirm New Password
                </label>
                <input
                  id="settings-confirm-password"
                  type="password"
                  required
                  minLength={8}
                  value={confirmNewPassword}
                  onChange={(e) => setConfirmNewPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full px-3 py-2 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)]"
                />
              </div>
            </div>
          </div>

          {passwordFeedback && (
            <div
              role="status"
              className={`rounded-lg border px-3 py-2 text-xs font-medium ${
                passwordFeedback.tone === 'success'
                  ? 'border-[var(--sv-success-fill)]/30 bg-[var(--sv-success-bg)] text-[var(--sv-success)]'
                  : 'border-[var(--sv-error-fill)]/30 bg-[var(--sv-error-bg)] text-[var(--sv-error)]'
              }`}
            >
              {passwordFeedback.text}
            </div>
          )}

          <button
            type="submit"
            disabled={passwordBusy}
            className="sv-primary-btn inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold disabled:opacity-60"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{passwordBusy ? 'Updating...' : 'Update Password'}</span>
          </button>
        </form>
      </section>

      {/* Service & Integration Status */}
      <section className="sv-card rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-[var(--sv-border)]">
          <h3 className="text-base font-semibold font-display text-[var(--sv-heading)]">
            Platform Services & Integration Status
          </h3>
          <p className="text-xs text-[var(--sv-text-secondary)]">
            {workspace.mode === 'firebase'
              ? 'Live Cloud Firestore & Firebase Auth backend status alongside optional server extensions.'
              : 'Live status of connected storage engines, persistence, payment gateways, and companion services.'}
          </p>
        </div>
        <div className="divide-y divide-[var(--sv-border)]">
          {workspace.integrations.map((item) => {
            const tone = item.state === 'IMPLEMENTED' ? 'success' : 'neutral';
            const label =
              item.state === 'IMPLEMENTED'
                ? 'Active'
                : item.state === 'ANDROID_APP'
                  ? 'Android Companion'
                  : 'Temporarily Unavailable';
            return (
              <div
                key={item.key}
                className="p-4 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="space-y-0.5 max-w-2xl">
                  <div className="text-sm font-medium text-[var(--sv-text)]">{item.name}</div>
                  <div className="text-xs text-[var(--sv-text-secondary)]">{item.detail}</div>
                </div>
                <StatusBadge compact tone={tone} label={label} />
              </div>
            );
          })}
        </div>
      </section>

      {/* Audit Log */}
      <section className="sv-card rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-[var(--sv-border)]">
          <h3 className="text-base font-semibold font-display text-[var(--sv-heading)]">
            Security & Activity Audit Log
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--sv-border)] text-xs text-[var(--sv-text-secondary)]">
                <th className="py-2.5 px-4 font-medium">Actor</th>
                <th className="py-2.5 px-3 font-medium">Action</th>
                <th className="py-2.5 px-3 font-medium">Resource</th>
                <th className="py-2.5 px-4 font-medium text-right">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--sv-border)] text-xs">
              {workspace.audit_log.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-6 px-4 text-xs text-[var(--sv-text-secondary)]">
                    No activity recorded yet.
                  </td>
                </tr>
              ) : (
                workspace.audit_log.slice(0, 15).map((entry) => (
                  <tr key={entry.id} className="hover:bg-[var(--sv-surface-muted)]/60">
                    <td className="py-2.5 px-4 font-mono">{entry.actor}</td>
                    <td className="py-2.5 px-3 font-medium text-[var(--sv-text)]">{entry.action}</td>
                    <td className="py-2.5 px-3 font-mono text-[var(--sv-text-secondary)]">
                      {entry.resource_type}
                    </td>
                    <td className="py-2.5 px-4 text-right tabular-nums text-[var(--sv-text-secondary)]">
                      {formatDateTime(entry.created_at)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Account Deletion */}
      <section className="sv-card rounded-xl border-[var(--sv-error)]/40 p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <div className="flex items-center gap-2 text-sm font-semibold font-display text-[var(--sv-error)]">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Delete Sky Vault Account</span>
          </div>
          <p className="text-xs text-[var(--sv-text-secondary)]">
            Permanently removes your Sky Vault user profile, encrypted storage credentials, pooled file index, and native Sky Vault bytes. Files stored inside your external provider accounts (R2, B2, Storj, Tigris, MEGA, WebDAV, SFTP) are left untouched.
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            setConfirmPhrase('');
            setDeleteError(null);
            setShowDeleteConfirm(true);
          }}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold text-[var(--sv-error)] border border-[var(--sv-error)]/40 bg-[var(--sv-error-bg)]/60 hover:bg-[var(--sv-error-bg)]"
        >
          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Delete Account</span>
        </button>
      </section>

      {showDeleteConfirm && (
        <div
          className="fixed inset-0 z-50 backdrop-blur-[2px] flex items-center justify-center p-4"
          style={{ backgroundColor: 'var(--sv-backdrop)' }}
          role="alertdialog"
          aria-modal="true"
          aria-labelledby="delete-account-title"
        >
          <div className="sv-card w-full max-w-md rounded-2xl border-[var(--sv-error)]/40 p-6 space-y-4">
            <h3
              id="delete-account-title"
              className="text-base font-bold font-display text-[var(--sv-error)]"
            >
              Permanently Delete Account?
            </h3>
            <p className="text-xs text-[var(--sv-text-secondary)] leading-relaxed">
              This will immediately delete your Sky Vault profile, encrypted storage credentials, unified pooled index, and native Sky Vault storage bytes. Your files inside external storage providers will remain untouched.
            </p>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[var(--sv-text)]">
                Type <code className="font-mono font-bold">DELETE</code> to confirm
              </label>
              <input
                type="text"
                value={confirmPhrase}
                onChange={(e) => setConfirmPhrase(e.target.value)}
                placeholder="DELETE"
                className="w-full px-3 py-2 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm font-mono text-[var(--sv-text)]"
              />
            </div>
            {deleteError && (
              <div className="text-xs text-[var(--sv-error)]">{deleteError}</div>
            )}
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setShowDeleteConfirm(false)}
                className="px-4 py-2 rounded-lg text-xs font-medium border border-[var(--sv-border)] bg-[var(--sv-input-bg)]"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleteBusy || confirmPhrase.trim() !== 'DELETE'}
                onClick={() => void handleConfirmDeleteAccount()}
                className="px-4 py-2 rounded-lg text-xs font-semibold bg-[var(--sv-error-fill)] text-white disabled:opacity-50"
              >
                {deleteBusy ? 'Deleting...' : 'Delete Forever'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
