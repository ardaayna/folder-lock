/** Tunable settings and constants. */

/** Text marker every encrypted file starts with. Changing it makes old files unreadable. */
export const MAGIC = "OFLK1:";

/** Default location of the synced keystore (vault-relative). Must NOT start with "." (Fit skips hidden files). */
export const DEFAULT_KEYSTORE_PATH = "folder-lock-keystore.json";

/** PBKDF2-SHA256 iterations for new password slots (OWASP 2023 recommendation). Stored per slot, so changing it only affects new passwords. */
export const PBKDF2_ITERATIONS = 600_000;

/** Minimum password length accepted when setting a password. */
export const MIN_PASSWORD_LENGTH = 8;

/** Default minutes of inactivity before locking (0 = only lock manually or when Obsidian closes). */
export const DEFAULT_AUTO_LOCK_MINUTES = 30;

/** File extensions that are never encrypted, because Obsidian would not be able to open them. */
export const DEFAULT_EXCLUDED_EXTENSIONS = ["canvas", "base"];

/** Image extensions decrypted in memory and shown inside notes. */
export const IMAGE_EXTENSIONS = ["png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "avif"];

/** Name shown for passkeys created by this plugin. */
export const PASSKEY_RP_NAME = "Obsidian Folder Lock";

/** localStorage key (device-only, never synced) for the Touch ID quick-unlock blob. */
export const TOUCH_ID_STORAGE_KEY = "folder-lock-touch-id";
