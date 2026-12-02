import { getTranslations } from 'next-intl/server';
import { Overview } from './_components/overview';

export async function generateMetadata() {
  const t = await getTranslations('portal.metadata');
  const auth = await getTranslations('auth');
  return { title: { absolute: `${t('overview')} | ${auth('brand')}` } };
}
export default function DashboardPage() {
  return <Overview />;
}
