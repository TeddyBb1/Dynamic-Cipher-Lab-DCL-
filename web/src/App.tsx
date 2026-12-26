import { Shell } from '@/components/Shell'
import { AppProvider, useApp } from '@/state/app'
import { Files } from '@/pages/Files'
import { ProfilePage } from '@/pages/Profile'
import { Research } from '@/pages/Research'
import { Guide } from '@/pages/Guide'

function Router() {
  const { route } = useApp()
  // Files stays mounted: visiting another page must not destroy a key or container that was not saved yet.
  return (
    <>
      <div hidden={route !== 'files'}><Files /></div>
      {route === 'profile' && <ProfilePage />}
      {route === 'research' && <Research />}
      {route === 'guide' && <Guide />}
    </>
  )
}
export default function App() { return <AppProvider><Shell><Router /></Shell></AppProvider> }
