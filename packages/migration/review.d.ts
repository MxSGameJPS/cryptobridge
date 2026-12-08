export interface ReviewRequirements {
  state: 'investigation-required' | 'review-required';
  reasons: string[];
  requirements: string[];
  approvalRequired: true;
  executionAuthorized: false;
}
export interface WorklistReview extends ReviewRequirements {
  schemaVersion: '1.0';
}
