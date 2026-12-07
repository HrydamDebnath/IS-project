export function ErrorBar({ message, onDismiss }: { message: string | null; onDismiss: () => void }) {
  if (!message) return null;
  return (
    <div className="errorbar" role="alert">
      <span>{message}</span>
      <button onClick={onDismiss} aria-label="Dismiss error">Dismiss</button>
    </div>
  );
}
