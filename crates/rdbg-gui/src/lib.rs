mod annotations;
mod app;
mod favorites;
mod graph;
mod mode;
mod overlay;
mod panels;
mod plugins;
mod settings;
mod theme;

pub use app::run;
pub use eframe;
pub use mode::GuiMode;
pub(crate) use app::load_static_pe;
