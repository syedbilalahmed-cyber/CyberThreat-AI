import { Outlet } from 'react-router-dom'
import { PublicNav } from '../components/navigation/PublicNav'
export function PublicLayout() { return <><PublicNav /><Outlet /></> }
