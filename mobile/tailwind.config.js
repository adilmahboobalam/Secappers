// Same colours and type as the desktop app (../tailwind.config.js), for phone screens.
import desktop from '../tailwind.config.js';

/** @type {import('tailwindcss').Config} */
export default {
  ...desktop,
  content: ['./index.html', './src/**/*.{vue,ts}'],
  darkMode: 'media',
};
