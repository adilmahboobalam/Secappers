import type { CapacitorConfig } from '@capacitor/cli';

// Development builds may talk to a local server over plain http (`npm run dev:local` on the PC).
// Release builds (SECAPPER_RELEASE=1 npx cap sync) allow only https.
const release = process.env.SECAPPER_RELEASE === '1';

const config: CapacitorConfig = {
  appId: 'app.secapper.mobile',
  appName: 'Secapper',
  webDir: 'dist',
  android: {
    allowMixedContent: !release,
  },
  server: {
    androidScheme: 'https',
    cleartext: !release,
  },
  plugins: {
    // The vault is on every screen: no screenshots, and a blank card in the recent-apps list.
    PrivacyScreen: { enable: true, preventScreenshots: true },
  },
};

export default config;
