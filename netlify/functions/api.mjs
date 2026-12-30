import serverless from 'serverless-http';
import { createApp } from '../../server/app.js';

const app = createApp({ wsEnabled: false });

export const handler = serverless(app, {
  binary: ['application/octet-stream', 'image/*', 'audio/*', 'video/*'],
  request(req) {
    // Netlify redirects /api/* to /.netlify/functions/api/*; normalize prefix back to /api/*
    if (req.url && req.url.startsWith('/.netlify/functions/api')) {
      req.url = req.url.replace('/.netlify/functions/api', '/api');
    }
  },
});
