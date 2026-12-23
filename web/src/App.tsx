import { Shell } from '@/components/Shell'
import { AppProvider, useApp } from '@/state/app'
import { Files } from '@/pages/Files'
import { ProfilePage } from '@/pages/Profile'
import { Research } from '@/pages/Research'
import { Guide } from '@/pages/Guide'

function Router() {
  const { route } = useApp()
  switch (route) {
    case 'profile': return <ProfilePage />
    case 'research': return <Research />
    case 'guide': return <Guide />
    default: return <Files />
  }
}
export default function App() { return <AppProvider><Shell><Router /></Shell></AppProvider> }
