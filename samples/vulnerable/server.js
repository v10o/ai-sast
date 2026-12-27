// Deliberately vulnerable Express app used to check the scanner. Do not deploy.
const express = require('express')
const { exec } = require('child_process')
const db = require('./db')

const app = express()
app.use(express.json())

app.get('/search', async (req, res) => {
  const rows = await db.query(`SELECT * FROM products WHERE name LIKE '%${req.query.q}%'`) // SQL injection
  res.json(rows)
})

app.get('/convert', (req, res) => {
  exec('convert ' + req.query.file + ' out.png', (err, out) => res.send(out)) // command injection
})

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>') // reflected XSS
})

app.get('/orders/:id', async (req, res) => {
  // IDOR: no check that the order belongs to the logged-in user.
  const order = await db.query('SELECT * FROM orders WHERE id = $1', [req.params.id])
  res.json(order)
})

app.listen(3000)
