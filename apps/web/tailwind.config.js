/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter"', "system-ui", "-apple-system", "sans-serif"],
        display: ['"Space Grotesk"', '"Inter"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        portal: {
          bg: "var(--portal-bg)",
          surface: "var(--portal-surface)",
          surface2: "var(--portal-surface-2)",
          border: "var(--portal-border)",
          text: "var(--portal-text)",
          muted: "var(--portal-muted)",
          accent: "var(--portal-accent)",
          accentSoft: "var(--portal-accent-soft)",
        },
      },
    },
  },
  plugins: [],
};
