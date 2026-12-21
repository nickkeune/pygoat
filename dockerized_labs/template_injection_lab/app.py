from flask import (
    Flask,
    abort,
    make_response,
    render_template,
    request,
    redirect,
    url_for,
)
import json
import os
import uuid

app = Flask(__name__)

# Blog posts are stored as data, never as template source.
BLOG_DIR = os.path.join(app.root_path, "data", "blogs")
os.makedirs(BLOG_DIR, exist_ok=True)


def _post_path(post_id):
    """Return the storage path for a post, or None if the id is not a UUID."""
    try:
        post_id = str(uuid.UUID(post_id))
    except (ValueError, TypeError, AttributeError):
        return None
    return os.path.join(BLOG_DIR, f"{post_id}.json")


def create_blog_post(title, content):
    """Create a new blog post with the given title and content."""
    post_id = str(uuid.uuid4())
    path = _post_path(post_id)
    tmp_path = f"{path}.tmp"
    try:
        with open(tmp_path, "w") as f:
            json.dump({"title": title, "content": content}, f)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    return post_id


def load_blog_post(post_id):
    """Load a blog post by id, or return None if it does not exist."""
    path = _post_path(post_id)
    if path is None or not os.path.isfile(path):
        return None
    with open(path, "r") as f:
        return json.load(f)


def get_blog_posts():
    """Get a list of all blog posts."""
    posts = []
    for name in os.listdir(BLOG_DIR):
        if not name.endswith(".json"):
            continue
        post_id = name[: -len(".json")]
        post = load_blog_post(post_id)
        if post is not None:
            posts.append({"post_id": post_id, "title": post.get("title") or "Untitled"})
    return posts

@app.route("/")
def index():
    """Display the main lab page with instructions."""
    return render_template("index.html")
    
@app.route("/toggle-theme")
def toggle_theme():
    current_theme = request.cookies.get("theme", "light")

    # Toggle theme
    new_theme = "dark" if current_theme == "light" else "light"

    response = make_response("", 204)
    response.set_cookie("theme", new_theme)

    return response


@app.route("/lab")
def lab():
    """Display the lab page with blog creation form and list of posts."""
    posts = get_blog_posts()
    return render_template("lab.html", posts=posts)


@app.route("/create_blog", methods=["POST"])
def create_blog():
    """Handle blog post creation."""
    title = request.form.get("title", "Untitled")
    content = request.form.get("content", "")

    post_id = create_blog_post(title, content)
    return redirect(url_for("view_blog", post_id=post_id))


@app.route("/blog/<post_id>")
def view_blog(post_id):
    """View a specific blog post."""
    post = load_blog_post(post_id)
    if post is None:
        abort(404)
    return render_template(
        "blog_post.html", title=post.get("title"), content=post.get("content")
    )




@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    debug = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes")
    app.run(host='0.0.0.0', port=5015, debug=debug)
