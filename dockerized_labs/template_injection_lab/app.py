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

# Blog posts are stored as JSON data, never as template source.
POSTS_DIR = os.path.join(app.root_path, "posts")
os.makedirs(POSTS_DIR, exist_ok=True)


def _post_path(post_id):
    """Return the storage path for a post ID, or None if the ID is not a UUID."""
    try:
        post_id = str(uuid.UUID(post_id))
    except (ValueError, TypeError, AttributeError):
        return None
    return os.path.join(POSTS_DIR, f"{post_id}.json")


def create_blog_post(title, content):
    """Create a new blog post with the given title and content."""
    post_id = str(uuid.uuid4())
    with open(_post_path(post_id), "w") as f:
        json.dump({"title": title, "content": content}, f)
    return post_id


def load_blog_post(post_id):
    """Load a blog post by ID, or return None if it does not exist."""
    filepath = _post_path(post_id)
    if filepath is None or not os.path.isfile(filepath):
        return None
    try:
        with open(filepath, "r") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def get_blog_posts():
    """Get a list of all blog posts."""
    posts = []
    for filename in os.listdir(POSTS_DIR):
        if filename.endswith(".json"):
            post_id = filename[: -len(".json")]
            post = load_blog_post(post_id)
            if post is not None:
                posts.append({"filename": post_id, "title": post.get("title") or "Untitled"})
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

    try:
        filename = create_blog_post(title, content)
        return redirect(url_for("view_blog", filename=filename))
    except Exception as e:
        return f"Error: {str(e)}", 400


@app.route("/blog/<filename>")
def view_blog(filename):
    """View a specific blog post."""
    post = load_blog_post(filename)
    if post is None:
        abort(404)
    return render_template(
        "blog_post.html", title=post.get("title", ""), content=post.get("content", "")
    )




@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    debug = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes")
    app.run(host='0.0.0.0', port=5015, debug=debug)
