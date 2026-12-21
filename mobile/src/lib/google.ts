// Sign in with Google on Android (FR-ACC-02). Google does not allow its sign-in page inside an
// app's web view, so the native Credential Manager does it, through the Capacitor plugin
// @capgo/capacitor-social-login. That plugin and the client ID are added when the keys are set
// up (docs/release/RELEASE.md); until then this reports "not available" and the button is hidden.
import { Capacitor, registerPlugin } from '@capacitor/core';

interface SocialLoginPlugin {
  initialize(o: { google: { webClientId: string } }): Promise<void>;
  login(o: { provider: 'google'; options: { scopes?: string[] } }): Promise<{ result: { idToken?: string | null } }>;
  logout(o: { provider: 'google' }): Promise<void>;
}

const SocialLogin = registerPlugin<SocialLoginPlugin>('SocialLogin');

/** The "Web application" OAuth client ID of the Firebase project (Google issues the ID token for it). */
export const googleClientId = import.meta.env.VITE_GOOGLE_WEB_CLIENT_ID || null;

export function googleAvailable(): boolean {
  return !!googleClientId && Capacitor.isNativePlatform() && Capacitor.isPluginAvailable('SocialLogin');
}

let ready: Promise<void> | null = null;

/** Shows Google's account picker and returns the ID token for Firebase. */
export async function googleIdToken(): Promise<string> {
  if (!googleAvailable()) throw new Error('Sign in with Google is not set up in this copy of Secapper.');
  ready ??= SocialLogin.initialize({ google: { webClientId: googleClientId! } });
  await ready;
  const r = await SocialLogin.login({ provider: 'google', options: { scopes: ['email', 'profile'] } });
  const token = r.result.idToken;
  if (!token) throw new Error('Google did not return a sign-in. Try again.');
  // Signed out of the plugin at once: the Secapper session is what keeps the user signed in.
  await SocialLogin.logout({ provider: 'google' }).catch(() => undefined);
  return token;
}
