/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        mono: ["'JetBrains Mono'", "ui-monospace", "monospace"],
      },
      colors: {
        ink: "#070a0f",
        panel: "#0d131c",
        edge: "#1b2735",
        neon: "#39ff8b",
        warn: "#ff5470",
        amber: "#ffb454",
        cyan: "#3bd6ff",
        muted: "#5b6b7d",
      },
    },
  },
  plugins: [],
};
