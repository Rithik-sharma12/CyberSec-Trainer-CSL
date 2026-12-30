import React, { useId } from 'react';

interface BrandLogoProps {
  size?: number;
  className?: string;
}

/**
 * C.H.A.P.T.R emblem: an angular chain-link "C" connecting three telemetry nodes
 * (copper recon -> cobalt correlation -> azure forward prediction vector)
 * framed inside a precision-cut dark glass octagon.
 */
export const BrandLogo: React.FC<BrandLogoProps> = ({ size = 36, className = '' }) => {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const strokeGrad = `${uid}-stroke`;
  const frameGrad = `${uid}-frame`;
  const glowFilter = `${uid}-glow`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={frameGrad} x1="4" y1="2" x2="36" y2="38" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1e293b" />
          <stop offset="55%" stopColor="#0f172a" />
          <stop offset="100%" stopColor="#090c14" />
        </linearGradient>
        <linearGradient id={strokeGrad} x1="9" y1="29" x2="31" y2="11" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#fb923c" />
          <stop offset="48%" stopColor="#3b82f6" />
          <stop offset="100%" stopColor="#7dd3fc" />
        </linearGradient>
        <filter id={glowFilter} x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="1.4" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* Outer precision-cut octagon frame */}
      <polygon
        points="12,2.5 28,2.5 37.5,12 37.5,28 28,37.5 12,37.5 2.5,28 2.5,12"
        fill={`url(#${frameGrad})`}
        stroke="rgba(147,197,253,0.42)"
        strokeWidth="1.25"
      />

      {/* Inner beveled facet ring */}
      <polygon
        points="13.2,5.5 26.8,5.5 34.5,13.2 34.5,26.8 26.8,34.5 13.2,34.5 5.5,26.8 5.5,13.2"
        stroke="rgba(255,255,255,0.08)"
        strokeWidth="0.8"
      />

      {/* Subtle crosshair ticks */}
      <line x1="20" y1="5.5" x2="20" y2="8.2" stroke="rgba(125,211,252,0.35)" strokeWidth="1" />
      <line x1="20" y1="31.8" x2="20" y2="34.5" stroke="rgba(251,146,60,0.32)" strokeWidth="1" />

      {/* Angular chain-link "C" trajectory path */}
      <path
        d="M27.5 26.5 L16 29.2 L10.2 20 L16 10.8 L27 13"
        stroke={`url(#${strokeGrad})`}
        strokeWidth="2.3"
        strokeLinecap="round"
        strokeLinejoin="round"
        filter={`url(#${glowFilter})`}
      />

      {/* Forward prediction arrow tip */}
      <path
        d="M24.5 9.8 L29.2 13.2 L24.2 15.8"
        stroke="#7dd3fc"
        strokeWidth="2.1"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Three telemetry chain nodes */}
      <circle cx="16" cy="29.2" r="2.2" fill="#090d16" stroke="#fb923c" strokeWidth="1.7" />
      <circle cx="10.2" cy="20" r="2.2" fill="#090d16" stroke="#3b82f6" strokeWidth="1.7" />
      <circle cx="16" cy="10.8" r="2.2" fill="#090d16" stroke="#38bdf8" strokeWidth="1.7" />

      {/* Core pulse anchor */}
      <circle cx="27.5" cy="26.5" r="1.8" fill="#fbbf24" />
      <circle cx="21.5" cy="20" r="1.6" fill="#38bdf8" opacity="0.85" />
      <line x1="12.6" y1="20" x2="19.6" y2="20" stroke="rgba(56,189,248,0.45)" strokeWidth="1" strokeDasharray="1.8 1.6" />
    </svg>
  );
};
