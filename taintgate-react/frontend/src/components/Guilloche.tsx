import { useMemo } from "react";

/** Security-paper rosette: layered hypotrochoids, the pattern printed on banknotes and cheques. */
export function Guilloche({ className }: { className?: string }) {
  const paths = useMemo(() => {
    const out: string[] = [];
    for (let k = 0; k < 7; k++) {
      const R = 150, r = 37 + k * 2.2, d = 62 + k * 4;
      const turns = r;
      let dpath = "";
      for (let i = 0; i <= 1800; i++) {
        const t = (i / 1800) * Math.PI * 2 * turns;
        const x = (R - r) * Math.cos(t) + d * Math.cos(((R - r) / r) * t);
        const y = (R - r) * Math.sin(t) - d * Math.sin(((R - r) / r) * t);
        dpath += (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
      }
      out.push(dpath);
    }
    return out;
  }, []);
  return (
    <svg className={className} viewBox="-230 -230 460 460" aria-hidden="true" preserveAspectRatio="xMidYMid slice">
      {paths.map((d, i) => (
        <path key={i} d={d} fill="none" stroke={i % 2 ? "var(--brass)" : "var(--teal)"} strokeWidth="0.45" opacity={0.55 - i * 0.04} />
      ))}
    </svg>
  );
}
