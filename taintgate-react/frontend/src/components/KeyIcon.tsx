export function KeyIcon({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 64 24" aria-hidden="true">
      <circle cx="11" cy="12" r="8" fill="none" stroke="currentColor" strokeWidth="3.5" />
      <rect x="18" y="10.5" width="42" height="3.2" fill="currentColor" />
      <rect x="47" y="13.5" width="3.4" height="6" fill="currentColor" />
      <rect x="54" y="13.5" width="3.4" height="4.5" fill="currentColor" />
    </svg>
  );
}
