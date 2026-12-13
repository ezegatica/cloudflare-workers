import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const backendTarget = 'http://localhost:8787';

export default defineConfig({
	plugins: [react()],
	server: {
		port: 5173,
		proxy: {
			'/api': backendTarget,
			'/.well-known': backendTarget,
			'/users': backendTarget,
			'/auth': backendTarget,
			'/validate': backendTarget,
			'/public-key': backendTarget,
			'/cert.pem': backendTarget,
		},
	},
});
