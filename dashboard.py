# dashboard.py
from flask import Flask, request, render_template_string
from detector import check_url

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head><title>PhishLens</title></head>
<body style="font-family:sans-serif;">
  <h1>🔎 PhishLens Dashboard</h1>
  <form method="POST">
    <input type="text" name="url" placeholder="Enter URL" size="50">
    <button type="submit">Check</button>
  </form>
  {% if result %}
    <h3>Result: {{result}}</h3>
  {% endif %}
</body>
</html>
"""

@app.route("/", methods=["GET","POST"])
def home():
    result = None
    if request.method == "POST":
        url = request.form["url"]
        result = check_url(url)
    return render_template_string(HTML, result=result)

if __name__ == "__main__":
    app.run(debug=True)
