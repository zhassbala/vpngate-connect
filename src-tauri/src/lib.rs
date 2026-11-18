mod app;
mod install_dev;

mod macos;

pub mod directory;
pub mod helper_runtime;
pub mod model;
pub mod probe;
pub mod profile;
pub mod protocol;

pub mod store;
pub mod supervisor;

pub fn run() {
    app::run();
}
