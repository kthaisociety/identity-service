import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { pages } from './catalog.mjs'

const files = {
  '/': 'index.html',
  '/catalog.mjs': 'catalog.mjs',
  '/viewer.js': 'viewer.js',
  '/impact.md': 'impact.md',
  '/mermaid.js': '.local/node_modules/mermaid/dist/mermaid.min.js',
}
for (const {id} of pages) files['/'+id+'.md'] = id+'.md'

createServer(async (req,res) => {
  if (!Object.hasOwn(files, req.url)) return res.writeHead(404).end()
  try {
    const data = await readFile(new URL(files[req.url], import.meta.url))
    const type = req.url === '/' ? 'text/html' : req.url.endsWith('js') ? 'text/javascript' : 'text/plain'
    res.writeHead(200, {'Content-Type': type+'; charset=utf-8','Cache-Control':'no-store'}).end(data)
  } catch {
    res.writeHead(500).end('Missing file. Check the setup instructions.')
  }
}).listen(18046,'127.0.0.1',()=>console.log('http://127.0.0.1:18046/'))
