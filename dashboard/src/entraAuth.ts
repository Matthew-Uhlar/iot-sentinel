import { PublicClientApplication } from '@azure/msal-browser';
import { fetchCurrentUser } from './api';
import type { AuthConfig, UserSession } from './types';

/**
 * Authenticates via Microsoft Entra ID (OIDC + PKCE + MFA) using MSAL Browser,
 * then resolves the user's normalized platform role via /api/auth/me.
 */
export async function signInWithEntra(config: AuthConfig): Promise<UserSession> {
  if (!config.entraClientId || !config.entraTenantId) {
    throw new Error('Entra ID client ID and tenant ID are not configured on the platform.');
  }

  const msalInstance = new PublicClientApplication({
    auth: {
      clientId: config.entraClientId,
      authority: `https://login.microsoftonline.com/${config.entraTenantId}`,
      redirectUri: window.location.origin,
    },
    cache: {
      cacheLocation: 'sessionStorage',
    },
  });

  await msalInstance.initialize();

  const scopes = config.entraApiScope
    ? [config.entraApiScope]
    : ['openid', 'profile', 'email'];

  const result = await msalInstance.loginPopup({ scopes });
  const token = result.accessToken || result.idToken;
  if (!token) {
    throw new Error('Microsoft Entra ID did not return a usable access token.');
  }

  const profile = await fetchCurrentUser(token);
  return {
    token,
    username: profile.username,
    role: profile.role,
  };
}
