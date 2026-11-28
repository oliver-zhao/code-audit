// Sample for the SARIF import tests: request input echoed into HTML.
function greet(req, res) {
  const name = req.query.name;
  res.send("<p>Hello " + name + "</p>");
}

function farewell(req, res) {
  res.send("<p>Bye " + req.query.name + "</p>");
}

module.exports = { greet, farewell };
