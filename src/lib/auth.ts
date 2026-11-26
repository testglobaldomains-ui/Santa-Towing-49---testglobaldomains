/**
 * Admin Authentication & Session Management
 *
 * Provides Email & Password authentication with cryptographic SHA-256 salted hashing.
 * Supports administrator (full access) and staff (restricted operations) roles,
 * and session lifecycle management with expiration.
 */

import { getContent, saveContent, resetContent } from '@/lib/contentStorage';
import { isDangerousKey, isValidEmail, safeJsonParse } from './security';

export interface AdminUser {
  email: string;
  role: 'admin' | 'staff';
  name: string;
}

export interface StoredAccount {
  email: string;
  role: 'admin' | 'staff';
  name: string;
  passwordHash: string;
}

export const AUTH_NOTICE =
  'Client-side authentication using salted SHA-256 hashing and sessionStorage. Connect a verified backend authentication provider before production deployment.';

export const CONVENIENCE_LOCK_NOTE = AUTH_NOTICE;

// Salt prefix for credential hashing via Web Crypto API
const AUTH_SALT = 'santa-towing-auth-salt-v2:';
const ACCOUNTS_STORAGE_KEY = 'admin.auth.accounts';
const SESSION_USER_KEY = 'santa_admin_authenticated_user';
const SESSION_EXPIRY_KEY = 'santa_admin_session_expiry';

// Session duration: 8 hours in milliseconds
const SESSION_DURATION_MS = 8 * 60 * 60 * 1000;

// Pre-computed salted SHA-256 hashes for configured accounts
// Formed by sha256(AUTH_SALT + email.toLowerCase().trim() + ':' + password.trim())
// Passwords are never stored or exposed in plain text.
const DEFAULT_ACCOUNTS: Record<string, StoredAccount> = {
  'demo.admin@example.com': {
    email: 'demo.admin@example.com',
    role: 'admin',
    name: 'Administrator',
    passwordHash: 'a28d3050a7858176db5f0bff6eb19c7627925c7a93ae024b23389ee7999794c8',
  },
  'demo.staff@example.com': {
    email: 'demo.staff@example.com',
    role: 'staff',
    name: 'Staff Operations',
    passwordHash: 'b6e6ef57c20b47a46881362f7eefb82506b7591014afa8c36c43806d270633a3',
  },
};

/**
 * Hash an email + password pair using Web Crypto API SHA-256
 */
export async function hashPassword(email: string, password: string): Promise<string> {
  const enc = new TextEncoder();
  const normalizedEmail = email.toLowerCase().trim();
  const normalizedPass = password.trim();
  const data = enc.encode(`${AUTH_SALT}${normalizedEmail}:${normalizedPass}`);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Legacy passcode hasher maintained for backwards compatibility
 */
export async function hashPasscode(passcode: string): Promise<string> {
  return hashPassword('admin@santatowing.com', passcode);
}

/**
 * Retrieves the currently registered accounts dictionary from contentStorage
 */
export function getStoredAccounts(): Record<string, StoredAccount> {
  const content = getContent();
  const stored = content[ACCOUNTS_STORAGE_KEY];
  const merged: Record<string, StoredAccount> = { ...DEFAULT_ACCOUNTS };
  if (stored && typeof stored === 'object' && !Array.isArray(stored)) {
    for (const [k, rawAcc] of Object.entries(stored as Record<string, unknown>)) {
      if (isDangerousKey(k) || !rawAcc || typeof rawAcc !== 'object' || Array.isArray(rawAcc)) {
        continue;
      }
      const acc = rawAcc as Partial<StoredAccount>;
      if (
        typeof acc.email === 'string' &&
        typeof acc.name === 'string' &&
        (acc.role === 'admin' || acc.role === 'staff') &&
        typeof acc.passwordHash === 'string' &&
        /^[a-f0-9]{64}$/i.test(acc.passwordHash)
      ) {
        merged[k.toLowerCase().trim()] = {
          email: acc.email.toLowerCase().trim(),
          name: acc.name,
          role: acc.role,
          passwordHash: acc.passwordHash,
        };
      }
    }
  }
  return merged;
}

/**
 * Saves updated accounts dictionary to contentStorage
 */
function saveStoredAccounts(accounts: Record<string, StoredAccount>): boolean {
  return saveContent(ACCOUNTS_STORAGE_KEY, accounts);
}

/**
 * Authenticates an email and password against registered accounts
 */
export async function authenticate(
  email: string,
  password: string
): Promise<{ success: boolean; error?: string; user?: AdminUser }> {
  const cleanEmail = email.trim().toLowerCase();
  const cleanPassword = password.trim();

  if (!cleanEmail) {
    return { success: false, error: 'Please enter your email address.' };
  }
  if (!cleanPassword) {
    return { success: false, error: 'Please enter your password.' };
  }

  if (isDangerousKey(cleanEmail)) {
    return {
      success: false,
      error: 'Invalid email address or password. Please verify and try again.',
    };
  }

  const accounts = getStoredAccounts();
  const account = Object.prototype.hasOwnProperty.call(accounts, cleanEmail)
    ? accounts[cleanEmail]
    : undefined;

  if (!account) {
    return {
      success: false,
      error: 'Invalid email address or password. Please verify and try again.',
    };
  }

  try {
    const computedHash = await hashPassword(cleanEmail, cleanPassword);
    if (computedHash !== account.passwordHash) {
      return {
        success: false,
        error: 'Invalid email address or password. Please verify and try again.',
      };
    }

    const user: AdminUser = {
      email: account.email,
      role: account.role,
      name: account.name,
    };

    loginSession(user);
    return { success: true, user };
  } catch (err) {
    return {
      success: false,
      error: 'A cryptographic verification error occurred. Please try again.',
    };
  }
}

/**
 * Registers a new portal account with salted SHA-256 hashing and least-privilege staff role
 */
export async function registerAccount(params: {
  name: string;
  email: string;
  password: string;
}): Promise<{ success: boolean; error?: string; user?: AdminUser }> {
  const cleanName = params.name.replace(/[\u0000-\u001F\u007F]/g, '').trim();
  const cleanEmail = params.email.trim().toLowerCase();
  const cleanPassword = params.password.trim();

  if (cleanName.length < 2 || cleanName.length > 80) {
    return { success: false, error: 'Please enter your full name (2 to 80 characters).' };
  }

  if (!isValidEmail(cleanEmail) || isDangerousKey(cleanEmail)) {
    return { success: false, error: 'Please enter a valid email address.' };
  }

  if (cleanPassword.length < 8 || cleanPassword.length > 128) {
    return {
      success: false,
      error: 'Password must be between 8 and 128 characters long.',
    };
  }

  const accounts = getStoredAccounts();
  if (Object.prototype.hasOwnProperty.call(accounts, cleanEmail)) {
    return {
      success: false,
      error: 'An account with this email address already exists. Please sign in instead.',
    };
  }

  try {
    const passwordHash = await hashPassword(cleanEmail, cleanPassword);
    const newAccount: StoredAccount = {
      email: cleanEmail,
      name: cleanName,
      role: 'staff',
      passwordHash,
    };

    const updatedAccounts: Record<string, StoredAccount> = {
      ...accounts,
      [cleanEmail]: newAccount,
    };

    const saved = saveStoredAccounts(updatedAccounts);
    if (!saved) {
      return {
        success: false,
        error: 'Unable to save the new account. Please check browser storage availability.',
      };
    }

    const user: AdminUser = {
      email: newAccount.email,
      role: newAccount.role,
      name: newAccount.name,
    };

    loginSession(user);
    return { success: true, user };
  } catch {
    return {
      success: false,
      error: 'An unexpected error occurred while creating your account. Please try again.',
    };
  }
}

/**
 * Starts an authenticated admin session with 8-hour expiry
 */
export function loginSession(user: AdminUser): void {
  if (typeof window === 'undefined') return;

  const expiry = Date.now() + SESSION_DURATION_MS;
  const safeUser: AdminUser = {
    email: user.email,
    role: user.role === 'staff' ? 'staff' : 'admin',
    name: user.name,
  };
  window.sessionStorage.setItem(SESSION_USER_KEY, JSON.stringify(safeUser));
  window.sessionStorage.setItem(SESSION_EXPIRY_KEY, expiry.toString());
  window.sessionStorage.removeItem('santa_admin_authenticated_session');
  window.dispatchEvent(new Event('santa_admin_auth_changed'));
}

/**
 * Ends the authenticated admin session and removes session tokens
 */
export function logoutSession(): void {
  if (typeof window === 'undefined') return;

  window.sessionStorage.removeItem(SESSION_USER_KEY);
  window.sessionStorage.removeItem(SESSION_EXPIRY_KEY);
  window.sessionStorage.removeItem('santa_admin_authenticated_session');
  window.dispatchEvent(new Event('santa_admin_auth_changed'));
}

function parseValidSessionUser(userJson: string | null): AdminUser | null {
  const parsed = safeJsonParse<Partial<AdminUser>>(userJson, 8192);
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    typeof parsed.email !== 'string' ||
    !parsed.email.trim() ||
    typeof parsed.name !== 'string' ||
    !parsed.name.trim() ||
    (parsed.role !== 'admin' && parsed.role !== 'staff')
  ) {
    return null;
  }
  return {
    email: parsed.email,
    name: parsed.name,
    role: parsed.role,
  };
}

/**
 * Checks if the current browser session is actively authenticated and unexpired
 */
export function isAuthenticated(): boolean {
  if (typeof window === 'undefined') return false;

  const userJson = window.sessionStorage.getItem(SESSION_USER_KEY);
  const expiryStr = window.sessionStorage.getItem(SESSION_EXPIRY_KEY);

  if (!userJson || !expiryStr) {
    window.sessionStorage.removeItem('santa_admin_authenticated_session');
    return false;
  }

  const expiry = Number(expiryStr);
  if (!Number.isFinite(expiry) || Date.now() > expiry) {
    logoutSession();
    return false;
  }

  const parsedUser = parseValidSessionUser(userJson);
  if (!parsedUser) {
    logoutSession();
    return false;
  }

  return true;
}

/**
 * Gets the currently authenticated user object, or null
 */
export function getCurrentUser(): AdminUser | null {
  if (typeof window === 'undefined') return null;
  if (!isAuthenticated()) return null;

  const userJson = window.sessionStorage.getItem(SESSION_USER_KEY);
  return parseValidSessionUser(userJson);
}

/**
 * Returns true if the logged-in user has the specified role
 */
export function hasRole(role: 'admin' | 'staff'): boolean {
  const user = getCurrentUser();
  if (!user) return false;
  if (role === 'staff') return true; // admin satisfies staff access
  return user.role === 'admin';
}

/**
 * Returns true if the logged-in user is a full Administrator
 */
export function isAdmin(): boolean {
  return hasRole('admin');
}

/**
 * Returns true if the logged-in user is Staff
 */
export function isStaff(): boolean {
  const user = getCurrentUser();
  return user?.role === 'staff';
}

/**
 * Updates an account's password by verifying current credentials and saving a new hash
 */
export async function updatePassword(
  email: string,
  oldPassword: string,
  newPassword: string
): Promise<{ success: boolean; error?: string }> {
  const cleanEmail = email.trim().toLowerCase();
  const cleanOld = oldPassword.trim();
  const cleanNew = newPassword.trim();

  if (!cleanNew || cleanNew.length < 6 || cleanNew.length > 128) {
    return { success: false, error: 'New password must be between 6 and 128 characters long.' };
  }

  if (isDangerousKey(cleanEmail)) {
    return { success: false, error: 'User account not found.' };
  }

  const accounts = getStoredAccounts();
  const account = Object.prototype.hasOwnProperty.call(accounts, cleanEmail)
    ? accounts[cleanEmail]
    : undefined;

  if (!account) {
    return { success: false, error: 'User account not found.' };
  }

  // Verify old password
  const oldHash = await hashPassword(cleanEmail, cleanOld);
  if (oldHash !== account.passwordHash) {
    return { success: false, error: 'Current password is incorrect.' };
  }

  // Hash new password
  const newHash = await hashPassword(cleanEmail, cleanNew);
  const updatedAccounts = {
    ...accounts,
    [cleanEmail]: {
      ...account,
      passwordHash: newHash,
    },
  };

  const saved = saveStoredAccounts(updatedAccounts);
  if (saved) {
    return { success: true };
  }
  return { success: false, error: 'Failed to save updated password in storage.' };
}

/**
 * Resets stored account overrides to defaults
 */
export function resetToDefaultAccounts(): boolean {
  logoutSession();
  return resetContent(ACCOUNTS_STORAGE_KEY);
}

// -------------------------------------------------------------
// Backwards compatibility functions to avoid breaking any callers
// -------------------------------------------------------------

export function hasPasscode(): boolean {
  return true;
}

export async function setPasscode(passcode: string): Promise<boolean> {
  const accounts = getStoredAccounts();
  const admin = Object.values(accounts).find((acc) => acc.role === 'admin');
  if (!admin) return false;
  const hash = await hashPassword(admin.email, passcode);
  const updated = {
    ...accounts,
    [admin.email]: { ...admin, passwordHash: hash },
  };
  return saveStoredAccounts(updated);
}

export async function verifyPasscode(passcode: string): Promise<boolean> {
  const accounts = Object.values(getStoredAccounts());
  for (const acc of accounts) {
    const res = await authenticate(acc.email, passcode);
    if (res.success) return true;
  }
  return false;
}

export function resetStoredPasscode(): boolean {
  return resetToDefaultAccounts();
}
