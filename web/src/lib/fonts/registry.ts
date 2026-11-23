import localFont from "next/font/local";
import { GeistPixelSquare } from "geist/font/pixel";

// IBM Plex is vendored (OFL-1.1, see ibm-plex/LICENSE.txt) rather than installed from npm:
// the @ibm/plex-* packages run a telemetry collector on install.
const ibmPlexSans = localFont({
  src: [
    { path: "./ibm-plex/IBMPlexSans-Light.woff2", weight: "300", style: "normal" },
    { path: "./ibm-plex/IBMPlexSans-Regular.woff2", weight: "400", style: "normal" },
    { path: "./ibm-plex/IBMPlexSans-Italic.woff2", weight: "400", style: "italic" },
    { path: "./ibm-plex/IBMPlexSans-Medium.woff2", weight: "500", style: "normal" },
    { path: "./ibm-plex/IBMPlexSans-SemiBold.woff2", weight: "600", style: "normal" },
  ],
  variable: "--font-ibm-plex-sans",
});
const ibmPlexMono = localFont({
  src: [
    { path: "./ibm-plex/IBMPlexMono-Regular.woff2", weight: "400", style: "normal" },
    { path: "./ibm-plex/IBMPlexMono-Medium.woff2", weight: "500", style: "normal" },
    { path: "./ibm-plex/IBMPlexMono-SemiBold.woff2", weight: "600", style: "normal" },
  ],
  variable: "--font-ibm-plex-mono",
});
const geist = localFont({ src: "../../../node_modules/geist/dist/fonts/geist-sans/Geist-Variable.woff2", variable: "--font-geist", preload: false });
const geistMono = localFont({ src: "../../../node_modules/geist/dist/fonts/geist-mono/GeistMono-Variable.woff2", variable: "--font-geist-mono", preload: false });

export const fontRegistry = {
  ibmPlexSans: { label: "IBM Plex Sans", font: ibmPlexSans },
  ibmPlexMono: { label: "IBM Plex Mono", font: ibmPlexMono },
  geist: { label: "Geist", font: geist },
  geistMono: { label: "Geist Mono", font: geistMono },
  geistPixelSquare: { label: "Geist Pixel Square", font: GeistPixelSquare },
} as const;

export type FontKey = keyof typeof fontRegistry;

export const fontVars = (Object.values(fontRegistry) as Array<(typeof fontRegistry)[FontKey]>)
  .map((f) => f.font.variable)
  .join(" ");

export const fontOptions = (Object.entries(fontRegistry) as [FontKey, { label: string; font: { variable: string } }][]).map(
  ([key, f]) => ({
    key,
    label: f.label,
    variable: f.font.variable,
  }),
);
