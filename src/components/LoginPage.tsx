import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  Mail,
  RotateCcw,
  ShieldCheck,
  User,
  UserPlus,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { APP_NAME } from '../lib/constants';
import { isFirebaseConfigured, signInWithGooglePopup } from '../lib/firebase';
import { ensureFirebaseUserProfile } from '../lib/firestoreVault';
import { isSupabaseConfigured, supabaseClient } from '../lib/supabase';
import type { ThemePreference } from '../types/skyvault';
import { SilverBrandLogo } from './SilverBrandLogo';
import { ThemeSelector } from './ThemeSelector';

interface LoginPageProps {
  mode: 'demo' | 'supabase' | 'firebase';
  themePreference: ThemePreference;
  supabaseRecoveryMode?: boolean;
  onClearSupabaseRecovery?: () => void;
  onSelectTheme: (theme: ThemePreference) => void;
  onLogin: (payload: {
    email: string;
    password: string;
  }) => Promise<{ role?: 'user' | 'admin'; is_admin?: boolean } | unknown>;
  onRegister: (payload: {
    full_name: string;
    email: string;
    password: string;
  }) => Promise<unknown>;
  onSupabaseSession?: (accessToken: string) => Promise<unknown>;
  onFirebaseSession?: (idToken: string) => Promise<unknown>;
  onRequestUserForgotPassword: (
    email: string,
  ) => Promise<{ accepted: boolean; email_configured: boolean; message: string }>;
  onConfirmUserResetPassword: (payload: {
    email: string;
    reset_code: string;
    new_password: string;
  }) => Promise<{ reset: boolean }>;
  onAuthenticated: (email: string) => void;
  onAdminAuthenticated: () => void;
  onReplaySplash: () => void;
}

type AuthTab = 'signin' | 'signup';
type RecoveryStep = 'none' | 'request' | 'confirm' | 'supabase_update';

export function LoginPage({
  mode,
  themePreference,
  supabaseRecoveryMode = false,
  onClearSupabaseRecovery,
  onSelectTheme,
  onLogin,
  onRegister,
  onSupabaseSession,
  onFirebaseSession,
  onRequestUserForgotPassword,
  onConfirmUserResetPassword,
  onAuthenticated,
  onAdminAuthenticated,
  onReplaySplash,
}: LoginPageProps) {
  const [authTab, setAuthTab] = useState<AuthTab>('signin');
  const [userRecoveryStep, setUserRecoveryStep] = useState<RecoveryStep>(
    supabaseRecoveryMode ? 'supabase_update' : 'none',
  );

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [recoveryEmail, setRecoveryEmail] = useState('');
  const [resetCode, setResetCode] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);

  const [errorText, setErrorText] = useState<string | null>(null);
  const [successText, setSuccessText] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (supabaseRecoveryMode) {
      setAuthTab('signin');
      setUserRecoveryStep('supabase_update');
      setErrorText(null);
      setSuccessText('Recovery link verified. Enter a new password for your account.');
    }
  }, [supabaseRecoveryMode]);

  function clearRecoveryFields() {
    setResetCode('');
    setNewPassword('');
    setConfirmNewPassword('');
    setShowNewPassword(false);
  }

  function switchTab(next: AuthTab) {
    setAuthTab(next);
    setUserRecoveryStep('none');
    setErrorText(null);
    setSuccessText(null);
    setShowPassword(false);
    setShowConfirmPassword(false);
    clearRecoveryFields();
  }

  function validatePasswordStrength(value: string): string | null {
    if (value.length < 8 || value.length > 128 || !/[a-zA-Z]/.test(value) || !/\d/.test(value)) {
      return 'Password must be 8–128 characters and include at least one letter and one number.';
    }
    return null;
  }

  async function handleGoogleSignIn() {
    setErrorText(null);
    setSuccessText(null);
    setSubmitting(true);
    try {
      const cred = await signInWithGooglePopup();
      const idToken = await cred.user.getIdToken();
      await ensureFirebaseUserProfile(cred.user.uid, {
        email: cred.user.email || '',
        full_name: cred.user.displayName || 'Sky Vault User',
        plan_id: 'free',
        theme_preference: themePreference,
        vault_used_bytes: 0,
      }).catch((syncErr) => {
        console.warn('Firestore profile bootstrap deferred:', syncErr);
      });
      if (onFirebaseSession) {
        await onFirebaseSession(idToken);
      }
      onAuthenticated(cred.user.email || '');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to sign in with Google';
      if (msg.includes('popup-closed-by-user')) {
        setErrorText('Google sign-in popup was closed before completion.');
      } else {
        setErrorText(msg);
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorText(null);
    setSuccessText(null);

    /* ==================== USER FORGOT / RESET FLOWS ==================== */
    if (authTab === 'signin' && userRecoveryStep === 'supabase_update') {
      const pwErr = validatePasswordStrength(newPassword);
      if (pwErr) {
        setErrorText(pwErr);
        return;
      }
      if (newPassword !== confirmNewPassword) {
        setErrorText('Passwords do not match.');
        return;
      }
      if (!supabaseClient) {
        setErrorText('Supabase authentication is not configured.');
        return;
      }
      setSubmitting(true);
      try {
        const { error } = await supabaseClient.auth.updateUser({ password: newPassword });
        if (error) throw new Error(error.message);
        clearRecoveryFields();
        setUserRecoveryStep('none');
        onClearSupabaseRecovery?.();
        setSuccessText('Your password has been updated. Sign in with your new password.');
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : 'Unable to update password');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (authTab === 'signin' && userRecoveryStep === 'request') {
      const trimmedRecovery = recoveryEmail.trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedRecovery)) {
        setErrorText('Enter a valid email address.');
        return;
      }
      setSubmitting(true);
      try {
        if (isSupabaseConfigured && supabaseClient) {
          const { error } = await supabaseClient.auth.resetPasswordForEmail(trimmedRecovery, {
            redirectTo: window.location.origin,
          });
          if (error) throw new Error(error.message);
          setSuccessText(
            'If an account exists for that email, a password reset link has been sent to your inbox.',
          );
        } else {
          const res = await onRequestUserForgotPassword(trimmedRecovery);
          setSuccessText(res.message);
          if (res.email_configured) {
            setUserRecoveryStep('confirm');
          }
        }
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : 'Unable to send reset request');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (authTab === 'signin' && userRecoveryStep === 'confirm') {
      const trimmedRecovery = recoveryEmail.trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedRecovery)) {
        setErrorText('Enter your account email address.');
        return;
      }
      if (!resetCode.trim()) {
        setErrorText('Enter the reset code from your email.');
        return;
      }
      const pwErr = validatePasswordStrength(newPassword);
      if (pwErr) {
        setErrorText(pwErr);
        return;
      }
      if (newPassword !== confirmNewPassword) {
        setErrorText('Passwords do not match.');
        return;
      }
      setSubmitting(true);
      try {
        await onConfirmUserResetPassword({
          email: trimmedRecovery,
          reset_code: resetCode.trim(),
          new_password: newPassword,
        });
        setEmail(trimmedRecovery);
        setPassword('');
        clearRecoveryFields();
        setUserRecoveryStep('none');
        setSuccessText('Password reset successfully. Sign in with your new password.');
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : 'Invalid or expired reset code');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    /* ==================== STANDARD USER SIGN IN / SIGN UP ==================== */
    const trimmedEmail = email.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setErrorText('Enter a valid email address.');
      return;
    }

    if (authTab === 'signup') {
      const trimmedName = fullName.trim().replace(/\s+/g, ' ');
      if (trimmedName.length < 2 || trimmedName.length > 80) {
        setErrorText('Enter your full name (2 to 80 characters).');
        return;
      }
      const pwErr = validatePasswordStrength(password);
      if (pwErr) {
        setErrorText(pwErr);
        return;
      }
      if (password !== confirmPassword) {
        setErrorText('Passwords do not match.');
        return;
      }

      setSubmitting(true);
      try {
        if (isSupabaseConfigured && supabaseClient) {
          const { data, error } = await supabaseClient.auth.signUp({
            email: trimmedEmail,
            password,
            options: {
              data: { full_name: trimmedName },
            },
          });
          if (error) {
            throw new Error(error.message);
          }
          if (!data.session?.access_token) {
            setSuccessText(
              'Account created. Check your inbox to verify your email address, then sign in.',
            );
            setAuthTab('signin');
            setPassword('');
            setConfirmPassword('');
            return;
          }
          if (onSupabaseSession) {
            await onSupabaseSession(data.session.access_token);
          }
        } else {
          await onRegister({
            full_name: trimmedName,
            email: trimmedEmail,
            password,
          });
        }
        onAuthenticated(trimmedEmail);
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : 'Unable to create account');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (!password || password.length < 6) {
      setErrorText('Password must be at least 6 characters.');
      return;
    }

    setSubmitting(true);
    try {
      if (isSupabaseConfigured && supabaseClient) {
        const { data, error } = await supabaseClient.auth.signInWithPassword({
          email: trimmedEmail,
          password,
        });
        if (error) {
          throw new Error(error.message);
        }
        if (!data.session?.access_token) {
          throw new Error('Supabase did not return an active session.');
        }
        if (onSupabaseSession) {
          await onSupabaseSession(data.session.access_token);
        }
        onAuthenticated(trimmedEmail);
      } else {
        const loginRes = (await onLogin({ email: trimmedEmail, password })) as {
          role?: 'user' | 'admin';
          is_admin?: boolean;
        } | null;
        if (loginRes?.is_admin || loginRes?.role === 'admin') {
          onAdminAuthenticated();
        } else {
          onAuthenticated(trimmedEmail);
        }
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : 'Unable to sign in');
    } finally {
      setSubmitting(false);
    }
  }

  const headerTitle =
    authTab === 'signup'
      ? `Create your ${APP_NAME} account`
      : userRecoveryStep !== 'none'
        ? 'Reset Your Password'
        : `Sign in to ${APP_NAME}`;

  const headerSubtitle =
    authTab === 'signup'
      ? 'Starts on Free · Connect up to 5 cloud drives immediately'
      : userRecoveryStep === 'request'
        ? 'Enter the email address for your Sky Vault account to request a password reset.'
        : userRecoveryStep === 'confirm'
          ? 'Enter the reset code from your email and choose a new password.'
          : userRecoveryStep === 'supabase_update'
            ? 'Choose a strong new password for your Supabase Sky Vault account.'
            : mode === 'firebase'
              ? 'Continue with Google or sign in with your Sky Vault account credentials.'
              : mode === 'supabase'
                ? 'Authenticate with your Supabase Sky Vault account.'
                : 'Sign in with your Sky Vault account credentials.';

  return (
    <div
      className="min-h-screen w-full bg-[var(--sv-bg)] text-[var(--sv-text)] flex flex-col justify-between p-4 sm:p-6"
      style={{ backgroundImage: 'var(--sv-ambient-glow)' }}
    >
      {/* Top Utility Row */}
      <header className="max-w-5xl w-full mx-auto flex flex-wrap items-center justify-between gap-4">
        <button
          type="button"
          onClick={onReplaySplash}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium text-[var(--sv-text-secondary)] hover:text-[var(--sv-heading)] hover:bg-[var(--sv-surface)] border border-transparent hover:border-[var(--sv-border)] transition-colors whitespace-nowrap shrink-0"
        >
          <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Replay Splash</span>
        </button>

        {/* Icon-Only Theme Selector */}
        <ThemeSelector value={themePreference} onChange={onSelectTheme} />
      </header>

      {/* Main Centered Auth Card + Silver Brand Showcase */}
      <main className="max-w-md w-full mx-auto my-8 space-y-6">
        <div className="flex flex-col items-center text-center">
          <SilverBrandLogo size="lg" />
        </div>

        <section className="sv-card rounded-2xl p-6 sm:p-7 space-y-5">
          {/* Segmented Mode Switcher: Sign In | Create Account */}
          <div
            role="tablist"
            aria-label="Authentication mode"
            className="grid grid-cols-2 p-1 rounded-lg bg-[var(--sv-input-bg)] border border-[var(--sv-border)]"
          >
            <button
              type="button"
              role="tab"
              aria-selected={authTab === 'signin'}
              onClick={() => switchTab('signin')}
              className={`px-2 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                authTab === 'signin'
                  ? 'bg-[var(--sv-accent)] text-[var(--sv-accent-text)] font-semibold'
                  : 'text-[var(--sv-text-secondary)] hover:text-[var(--sv-text)]'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={authTab === 'signup'}
              onClick={() => switchTab('signup')}
              className={`px-2 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                authTab === 'signup'
                  ? 'bg-[var(--sv-accent)] text-[var(--sv-accent-text)] font-semibold'
                  : 'text-[var(--sv-text-secondary)] hover:text-[var(--sv-text)]'
              }`}
            >
              Create Account
            </button>
          </div>

          <div className="space-y-1">
            <h1 className="text-xl font-bold font-display text-[var(--sv-heading)]">
              {headerTitle}
            </h1>
            <p className="text-xs text-[var(--sv-text-secondary)]">{headerSubtitle}</p>
          </div>

          {errorText && (
            <div
              role="alert"
              className="rounded-lg border border-[var(--sv-error)]/30 bg-[var(--sv-error-bg)] px-3 py-2 text-xs text-[var(--sv-error)]"
            >
              {errorText}
            </div>
          )}

          {successText && (
            <div
              role="status"
              className="rounded-lg border border-[var(--sv-success)]/30 bg-[var(--sv-success-bg)] px-3 py-2 text-xs text-[var(--sv-success)] flex items-start gap-2"
            >
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{successText}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {authTab === 'signin' && userRecoveryStep !== 'none' ? (
              /* ==================== USER FORGOT PASSWORD FORMS ==================== */
              <>
                {userRecoveryStep !== 'supabase_update' && (
                  <div className="space-y-1.5">
                    <label
                      htmlFor="user-recovery-email"
                      className="block text-xs font-medium text-[var(--sv-text)]"
                    >
                      Account Email Address
                    </label>
                    <div className="relative">
                      <Mail
                        className="w-4 h-4 text-[var(--sv-text-secondary)] absolute left-3 top-1/2 -translate-y-1/2"
                        aria-hidden="true"
                      />
                      <input
                        id="user-recovery-email"
                        type="email"
                        autoComplete="email"
                        value={recoveryEmail}
                        onChange={(e) => setRecoveryEmail(e.target.value)}
                        placeholder="name@domain.com"
                        className="w-full pl-9 pr-3 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                      />
                    </div>
                  </div>
                )}

                {userRecoveryStep === 'confirm' && (
                  <div className="space-y-1.5">
                    <label
                      htmlFor="user-reset-code"
                      className="block text-xs font-medium text-[var(--sv-text)]"
                    >
                      Reset Verification Code
                    </label>
                    <input
                      id="user-reset-code"
                      type="text"
                      value={resetCode}
                      onChange={(e) => setResetCode(e.target.value)}
                      placeholder="Enter code from email"
                      className="w-full px-3 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm font-mono uppercase text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                    />
                  </div>
                )}

                {(userRecoveryStep === 'confirm' || userRecoveryStep === 'supabase_update') && (
                  <>
                    <div className="space-y-1.5">
                      <label
                        htmlFor="user-new-password"
                        className="block text-xs font-medium text-[var(--sv-text)]"
                      >
                        New Password
                      </label>
                      <div className="relative">
                        <Lock
                          className="w-4 h-4 text-[var(--sv-text-secondary)] absolute left-3 top-1/2 -translate-y-1/2"
                          aria-hidden="true"
                        />
                        <input
                          id="user-new-password"
                          type={showNewPassword ? 'text' : 'password'}
                          autoComplete="new-password"
                          value={newPassword}
                          onChange={(e) => setNewPassword(e.target.value)}
                          placeholder="Minimum 8 chars (letter + number)"
                          className="w-full pl-9 pr-10 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                        />
                        <button
                          type="button"
                          onClick={() => setShowNewPassword((v) => !v)}
                          aria-label={showNewPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-[var(--sv-text-secondary)] hover:text-[var(--sv-text)]"
                        >
                          {showNewPassword ? (
                            <EyeOff className="w-4 h-4" aria-hidden="true" />
                          ) : (
                            <Eye className="w-4 h-4" aria-hidden="true" />
                          )}
                        </button>
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <label
                        htmlFor="user-confirm-new-password"
                        className="block text-xs font-medium text-[var(--sv-text)]"
                      >
                        Confirm New Password
                      </label>
                      <input
                        id="user-confirm-new-password"
                        type={showNewPassword ? 'text' : 'password'}
                        autoComplete="new-password"
                        value={confirmNewPassword}
                        onChange={(e) => setConfirmNewPassword(e.target.value)}
                        placeholder="Re-enter your new password"
                        className="w-full px-3 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                      />
                    </div>
                  </>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="sv-primary-btn w-full min-h-[44px] inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg text-sm font-semibold disabled:opacity-60 whitespace-nowrap"
                >
                  <span>
                    {submitting
                      ? 'Processing...'
                      : userRecoveryStep === 'request'
                        ? 'Send Reset Instructions'
                        : 'Update Password'}
                  </span>
                  <ArrowRight className="w-4 h-4" aria-hidden="true" />
                </button>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setErrorText(null);
                      setSuccessText(null);
                      clearRecoveryFields();
                      onClearSupabaseRecovery?.();
                      setUserRecoveryStep('none');
                    }}
                    className="inline-flex items-center gap-1 font-medium text-[var(--sv-text-secondary)] hover:text-[var(--sv-heading)]"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Back to Sign In</span>
                  </button>
                  {!isSupabaseConfigured && userRecoveryStep === 'request' && (
                    <button
                      type="button"
                      onClick={() => {
                        setErrorText(null);
                        setUserRecoveryStep('confirm');
                      }}
                      className="font-medium text-[var(--sv-accent-link)] hover:underline"
                    >
                      Already have a reset code?
                    </button>
                  )}
                  {userRecoveryStep === 'confirm' && (
                    <button
                      type="button"
                      onClick={() => {
                        setErrorText(null);
                        setUserRecoveryStep('request');
                      }}
                      className="font-medium text-[var(--sv-accent-link)] hover:underline"
                    >
                      Request new code
                    </button>
                  )}
                </div>
              </>
            ) : (
              /* ==================== STANDARD SIGN IN / SIGN UP ==================== */
              <>
                {authTab === 'signup' && (
                  <div className="space-y-1.5">
                    <label
                      htmlFor="signup-full-name"
                      className="block text-xs font-medium text-[var(--sv-text)]"
                    >
                      Full Name
                    </label>
                    <div className="relative">
                      <User
                        className="w-4 h-4 text-[var(--sv-text-secondary)] absolute left-3 top-1/2 -translate-y-1/2"
                        aria-hidden="true"
                      />
                      <input
                        id="signup-full-name"
                        type="text"
                        autoComplete="name"
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        placeholder="Your full name"
                        className="w-full pl-9 pr-3 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                      />
                    </div>
                  </div>
                )}

                <div className="space-y-1.5">
                  <label
                    htmlFor="auth-email"
                    className="block text-xs font-medium text-[var(--sv-text)]"
                  >
                    Email Address
                  </label>
                  <div className="relative">
                    <Mail
                      className="w-4 h-4 text-[var(--sv-text-secondary)] absolute left-3 top-1/2 -translate-y-1/2"
                      aria-hidden="true"
                    />
                    <input
                      id="auth-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="name@domain.com"
                      className="w-full pl-9 pr-3 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="auth-password"
                      className="block text-xs font-medium text-[var(--sv-text)]"
                    >
                      Password
                    </label>
                    <div className="flex items-center gap-3">
                      {authTab === 'signin' && (
                        <button
                          type="button"
                          onClick={() => {
                            setErrorText(null);
                            setSuccessText(null);
                            setRecoveryEmail(email);
                            clearRecoveryFields();
                            setUserRecoveryStep('request');
                          }}
                          className="text-xs font-medium text-[var(--sv-accent-link)] hover:underline whitespace-nowrap"
                        >
                          Forgot password?
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="relative">
                    <Lock
                      className="w-4 h-4 text-[var(--sv-text-secondary)] absolute left-3 top-1/2 -translate-y-1/2"
                      aria-hidden="true"
                    />
                    <input
                      id="auth-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete={authTab === 'signup' ? 'new-password' : 'current-password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={
                        authTab === 'signup' ? 'Minimum 8 characters' : 'Enter your password'
                      }
                      className="w-full pl-9 pr-10 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-[var(--sv-text-secondary)] hover:text-[var(--sv-text)]"
                    >
                      {showPassword ? (
                        <EyeOff className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <Eye className="w-4 h-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                  {authTab === 'signup' && (
                    <p className="text-[11px] text-[var(--sv-text-secondary)]">
                      Use at least 8 characters with both letters and numbers.
                    </p>
                  )}
                </div>

                {authTab === 'signup' && (
                  <div className="space-y-1.5">
                    <label
                      htmlFor="signup-confirm-password"
                      className="block text-xs font-medium text-[var(--sv-text)]"
                    >
                      Confirm Password
                    </label>
                    <div className="relative">
                      <Lock
                        className="w-4 h-4 text-[var(--sv-text-secondary)] absolute left-3 top-1/2 -translate-y-1/2"
                        aria-hidden="true"
                      />
                      <input
                        id="signup-confirm-password"
                        type={showConfirmPassword ? 'text' : 'password'}
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="Re-enter your password"
                        className="w-full pl-9 pr-10 py-2.5 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] text-sm text-[var(--sv-text)] placeholder:text-[var(--sv-text-secondary)]"
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirmPassword((v) => !v)}
                        aria-label={
                          showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                        }
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-[var(--sv-text-secondary)] hover:text-[var(--sv-text)]"
                      >
                        {showConfirmPassword ? (
                          <EyeOff className="w-4 h-4" aria-hidden="true" />
                        ) : (
                          <Eye className="w-4 h-4" aria-hidden="true" />
                        )}
                      </button>
                    </div>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="sv-primary-btn w-full min-h-[44px] inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg text-sm font-semibold disabled:opacity-60 whitespace-nowrap"
                >
                  {authTab === 'signup' ? (
                    <>
                      <UserPlus className="w-4 h-4" aria-hidden="true" />
                      <span>{submitting ? 'Creating account...' : 'Create Account'}</span>
                    </>
                  ) : (
                    <>
                      <span>{submitting ? 'Signing in...' : 'Sign In to Vault'}</span>
                      <ArrowRight className="w-4 h-4" aria-hidden="true" />
                    </>
                  )}
                </button>

                {isFirebaseConfigured && (
                  <>
                    <div className="relative flex items-center py-1">
                      <div className="flex-grow border-t border-[var(--sv-border)]" />
                      <span className="mx-3 shrink text-[11px] uppercase tracking-wider text-[var(--sv-text-secondary)]">
                        or
                      </span>
                      <div className="flex-grow border-t border-[var(--sv-border)]" />
                    </div>
                    <button
                      type="button"
                      disabled={submitting}
                      onClick={() => void handleGoogleSignIn()}
                      className="w-full min-h-[44px] inline-flex items-center justify-center gap-2.5 py-2.5 px-4 rounded-lg border border-[var(--sv-border)] bg-[var(--sv-input-bg)] hover:bg-[var(--sv-surface-muted)] text-sm font-semibold text-[var(--sv-text)] transition-colors disabled:opacity-60 whitespace-nowrap"
                    >
                      <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                        <path
                          fill="#4285F4"
                          d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
                        />
                        <path
                          fill="#34A853"
                          d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
                        />
                        <path
                          fill="#FBBC05"
                          d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
                        />
                        <path
                          fill="#EA4335"
                          d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
                        />
                      </svg>
                      <span>Continue with Google</span>
                    </button>
                  </>
                )}
              </>
            )}
          </form>

          <div className="pt-3 border-t border-[var(--sv-border)] space-y-2.5">
            <div className="text-center text-xs text-[var(--sv-text-secondary)]">
              {authTab === 'signin' ? (
                <>
                  New to {APP_NAME}?{' '}
                  <button
                    type="button"
                    onClick={() => switchTab('signup')}
                    className="font-semibold text-[var(--sv-accent-link)] hover:underline"
                  >
                    Create an account
                  </button>
                </>
              ) : (
                <>
                  Already have an account?{' '}
                  <button
                    type="button"
                    onClick={() => switchTab('signin')}
                    className="font-semibold text-[var(--sv-accent-link)] hover:underline"
                  >
                    Sign in
                  </button>
                </>
              )}
            </div>

            <div className="flex items-center gap-2 text-xs text-[var(--sv-text-secondary)]">
              <ShieldCheck
                className="w-4 h-4 text-[var(--sv-accent-link)] shrink-0"
                aria-hidden="true"
              />
              <span>
                Passwords are salted & hashed server-side; cloud storage credentials are AES-256-GCM encrypted and never touch the browser.
              </span>
            </div>
          </div>
        </section>
      </main>

      <footer className="max-w-5xl w-full mx-auto text-center text-xs text-[var(--sv-text-secondary)]">
        {APP_NAME} · Unified Cloud Storage, Lossless Backup & Recovery
      </footer>
    </div>
  );
}
