import { getTranslations } from 'next-intl/server';
import { notFound } from 'next/navigation';
import { AuthCard, AuthLink } from '../_components/auth-card';
import { PrivilegedAccess } from './privileged-access';

export async function generateMetadata() {
  const t = await getTranslations('privileged');
  return { title: t('title') };
}

export default async function PrivilegedAccessPage() {
  if (process.env.IDENTITY_T17A_DISPOSABLE_BROWSER !== 'true') notFound();
  const t = await getTranslations('privileged');
  const auth = await getTranslations('auth.pages');
  return (
    <AuthCard title={t('title')} description={t('intro')}
      footer={<AuthLink href="/login">{auth('returnSignIn')}</AuthLink>}>
      <noscript><p>{t('noScript')}</p></noscript>
      <PrivilegedAccess />
    </AuthCard>
  );
}
