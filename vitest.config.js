import { defineConfig } from 'vitest/config';
import path from 'path';

export default defineConfig({
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
      '@crypto': path.resolve(__dirname, 'src/crypto'),
      '@components': path.resolve(__dirname, 'src/components'),
      '@context': path.resolve(__dirname, 'src/context'),
      '@hooks': path.resolve(__dirname, 'src/hooks'),
      '@services': path.resolve(__dirname, 'src/services'),
      '@utils': path.resolve(__dirname, 'src/utils')
    }
  },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: ['./tests/unit/setup.js'],
    include: ['tests/**/*.test.js'],
    testTimeout: 30000,
    hookTimeout: 30000,
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json', 'html'],
      include: ['src/**/*.{js,jsx}'],
      exclude: [
        'src/main.jsx',
        'src/components/**/*.{js,jsx}',
        'src/context/**/*.{js,jsx}',
        'src/hooks/**/*.{js,jsx}',
        'src/services/**/*.{js,jsx}',
        'src/**/*.test.{js,jsx}',
        'node_modules/**'
      ],
      reportsDirectory: './coverage',
      reportOnFailure: true
    }
  }
});