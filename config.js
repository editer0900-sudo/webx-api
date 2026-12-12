'use strict';
// Deployment-time browser configuration.
//
// Leave apiBase empty when the frontend and the Node.js scanner share one
// origin. When the frontend is served by static hosting (for example
// InfinityFree), set apiBase to the public HTTPS origin of the Node.js backend,
// without a trailing slash and without "/api":
//
//   window.WEBX_CONFIG = { apiBase: 'https://webx-api.example.com' };
//
// The backend must list this page's exact origin in WEBX_CORS_ORIGINS.
window.WEBX_CONFIG = {
  apiBase: 'https://webx-test-ai-backend.onrender.com'
};
