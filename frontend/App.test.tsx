// @vitest-environment jsdom
import {it,expect,vi} from 'vitest'
import {render,screen,fireEvent} from '@testing-library/react'
import {MemoryRouter} from 'react-router-dom'
import App from './App'
it('routes, analyzes and clears session',async()=>{
vi.stubGlobal('fetch',vi.fn(async (url:string)=>({ok:true,json:async()=>url.endsWith('status')?{models:{},providers:{}}:{type:'url',id:'test',score:15,time:new Date().toISOString(),level:'Low',details:{},findings:{}}})))
render(<MemoryRouter><App/></MemoryRouter>)
fireEvent.click(screen.getAllByText('URL Scanner')[0])
fireEvent.change(await screen.findByRole('textbox'),{target:{value:'https://example.org'}})
fireEvent.click(screen.getByText('Analyze'))
await screen.findByText('Download PDF')
fireEvent.click(screen.getByText('Dashboard'))
await screen.findByText('Low 15')
fireEvent.click(screen.getByText('Clear session'))
screen.getByText('No scans yet')
expect(fetch).toHaveBeenCalledTimes(2)
})
