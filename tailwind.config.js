/** @type {import('tailwindcss').Config} */
export default {
  // templates/ is scanned because <body> in index.html carries layout classes (bg-gray-900, min-h-screen).
  content: ['./src/**/*.{js,jsx}', './templates/**/*.html'],
  darkMode: 'class',
  theme: { extend: {} },
  plugins: []
};