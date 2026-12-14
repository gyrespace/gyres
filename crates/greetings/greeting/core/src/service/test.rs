use super::*;
use crate::fakes::FakeGreetingTemplateRepo;
use crate::models::InvalidName;

#[tokio::test]
async fn greets_the_given_name() {
    let service = GreetingServiceImpl::new(FakeGreetingTemplateRepo::new("Hi, {name}!"));
    let name = Name::try_from("  Ada ".to_owned()).expect("valid name");

    let greeting = service.greet(Some(name)).await.expect("greeting");

    assert_eq!(greeting.message, "Hi, Ada!");
}

#[tokio::test]
async fn greets_the_default_name_without_one() {
    let service = GreetingServiceImpl::new(FakeGreetingTemplateRepo::new("Hi, {name}!"));

    let greeting = service.greet(None).await.expect("greeting");

    assert_eq!(greeting.message, "Hi, world!");
}

#[tokio::test]
async fn reports_a_failing_template_store() {
    let service = GreetingServiceImpl::new(FakeGreetingTemplateRepo::failing());

    let result = service.greet(None).await;

    assert!(matches!(result, Err(GreetingError::Internal(_))));
}

#[test]
fn rejects_blank_and_overlong_names() {
    assert_eq!(Name::try_from("   ".to_owned()), Err(InvalidName::Empty));
    assert_eq!(Name::try_from("a".repeat(65)), Err(InvalidName::TooLong));
}
