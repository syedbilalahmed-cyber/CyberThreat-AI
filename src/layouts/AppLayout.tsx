import { Outlet } from 'react-router-dom'
import { AppNavigation } from '../components/navigation/AppNavigation'
export function AppLayout() { return <AppNavigation><Outlet /></AppNavigation> }
