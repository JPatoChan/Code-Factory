export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path
        d="M16 2.5 4.5 6.8v8.6c0 7 4.8 11.6 11.5 14.1 6.7-2.5 11.5-7.1 11.5-14.1V6.8L16 2.5Z"
        stroke="#46D9BA"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="m13 12-4 4 4 4M19 12l4 4-4 4"
        stroke="#46D9BA"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path d="m17.2 11-2.4 10" stroke="#269C87" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}
