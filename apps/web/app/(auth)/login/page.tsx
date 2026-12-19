import { getTranslations } from 'next-intl/server';
import { AuthCard, AuthLink } from '../_components/auth-card';
import { LoginScreen } from '../_components/screens';

export async function generateMetadata() {
  const t = await getTranslations('auth.pages');
  return { title: t('login.metadata') };
}

export default async function LoginPage() {
  const t = await getTranslations('auth');
  const loginEnabled = process.env.NEXT_PUBLIC_LOGIN_ENABLED === 'true';
  const methods =
    process.env.NEXT_PUBLIC_SESSION_AUTHORITY_MODE === 'sql'
      ? 'login.sqlMethods'
      : 'login.ordinaryMethods';
  const privileged = process.env.IDENTITY_T17A_DISPOSABLE_BROWSER === 'true'
    ? await getTranslations('privileged') : undefined;
  return (
    <AuthCard
      title={t('pages.login.title')}
      description={t(loginEnabled ? methods : 'pages.login.description')}
      footer={
        <>
          <span>{t('pages.login.new')}</span>
          <AuthLink href="/register">{t('home.register')}</AuthLink>
        </>
      }
    >
      <LoginScreen enabled={loginEnabled} />
      {privileged && <AuthLink href="/privileged">{privileged('title')}</AuthLink>}
    </AuthCard>
  );
}
