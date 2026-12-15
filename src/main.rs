mod auth;
mod config;
mod mount;
mod secrets;

fn main() {
    let _ = (auth::authenticate("x"), secrets::load("a", secrets::Kind::Password));
}
