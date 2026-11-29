// The red SADE button above the chat button: opens Configure test on the inventory.
import { useNavigate } from 'react-router';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';

export function TestLauncher() {
  const t = useT();
  const navigate = useNavigate();
  return <Button size="icon" aria-label={t('Run test')} title={t('Run test')} onClick={() => navigate('/inventory?test=all')}
    className="fixed right-5 bottom-[84px] z-30 size-12 rounded-full bg-[#c62f2a] shadow-lg hover:bg-[#a92722] sm:right-8 sm:bottom-[92px]">
    <img src="/logo-white.svg" alt="" width={22} height={27} className="h-[27px] w-[22px] object-contain" />
  </Button>;
}
