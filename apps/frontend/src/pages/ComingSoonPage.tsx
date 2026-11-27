import { useParams } from 'react-router';
import { Empty } from '../components/states';
import { useT } from '../i18n/i18n';
import { PageHead } from '../layout/Shell';
import { PAGE_TITLES } from '../layout/nav';

export function ComingSoon() {
  return <Empty title="Coming Soon" text="This screen is not part of dashboard v1 yet." />;
}

export function ComingSoonPage() {
  const t = useT();
  const { page = '' } = useParams();
  const title = PAGE_TITLES[page];
  if (!title) {
    return (
      <>
        <PageHead title={t('Page Not Found')} />
        <Empty title="Page Not Found" text="Pick a screen from the menu." />
      </>
    );
  }
  return (
    <>
      <PageHead title={t(title)} />
      <ComingSoon />
    </>
  );
}
