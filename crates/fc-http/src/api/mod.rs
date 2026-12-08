//! The management API: the generated Connect services over [`fc_app::App`].

mod account_enrollment;
mod apple_business;
mod apps_books;
mod auth;
mod authority;
mod cert_exceptions;
mod command;
mod convert;
mod desired;
mod enrollment;
mod enrollment_link;
mod enrollment_origin;
mod events;
mod pushcert;
mod measure;
mod settings;
mod system;
mod vault;
mod workflow;

pub(crate) use auth::{key_ok, require_key};
pub(crate) use authority::pem;
pub(crate) use measure::measure_calls;

use crate::Shared;
use fc_api::connectrpc::Router;
use std::sync::Arc;

/// Every service, registered once. Each is its own type because a generated `add_service` picks the service
/// from the type.
pub(crate) fn connect_router(shared: Arc<Shared>) -> Router {
    Router::new()
        .add_service(Arc::new(command::Commands(shared.clone())))
        .add_service(Arc::new(enrollment::Enrollments(shared.clone())))
        .add_service(Arc::new(pushcert::PushCerts(shared.clone())))
        .add_service(Arc::new(events::Events(shared.clone())))
        .add_service(Arc::new(settings::Settings(shared.clone())))
        .add_service(Arc::new(cert_exceptions::CertExceptions(shared.clone())))
        .add_service(Arc::new(enrollment_link::EnrollmentLinks(shared.clone())))
        .add_service(Arc::new(authority::Authorities(shared.clone())))
        .add_service(Arc::new(apple_business::AppleBusiness(shared.clone())))
        .add_service(Arc::new(account_enrollment::AccountEnrollments(shared.clone())))
        .add_service(Arc::new(enrollment_origin::EnrollmentOrigins(shared.clone())))
        .add_service(Arc::new(desired::Groups(shared.clone())))
        .add_service(Arc::new(desired::Blueprints(shared.clone())))
        .add_service(Arc::new(desired::Reconcile(shared.clone())))
        .add_service(Arc::new(desired::Compliances(shared.clone())))
        .add_service(Arc::new(desired::Ddms(shared.clone())))
        .add_service(Arc::new(desired::Catalogs(shared.clone())))
        .add_service(Arc::new(workflow::Workflows(shared.clone())))
        .add_service(Arc::new(vault::Vault(shared.clone())))
        .add_service(Arc::new(apps_books::AppsAndBooks(shared.clone())))
        .add_service(Arc::new(system::System(shared.clone())))
}
