export const isPublicDemo = () => import.meta.env.VITE_PUBLIC_BANK_DEMO === 'true';
export const publicDemo = isPublicDemo();

export const demoRestrictionEvent = 'sade:demo-write-blocked';
