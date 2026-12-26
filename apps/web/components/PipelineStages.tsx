import { PIPELINE_STAGES, type JobStatus } from "@/lib/types";

const STAGE_ORDER = PIPELINE_STAGES.map((s) => s.status);

export function PipelineStages({ status }: { status: JobStatus }) {
  const isFailed = status === "FAILED" || status === "ESCALATED_MANUAL_REVIEW";
  const isComplete = status === "COMPLETED";
  const currentIndex = STAGE_ORDER.indexOf(status);

  return (
    <div className="stage-track">
      {PIPELINE_STAGES.map((stage, index) => {
        let className = "stage";
        if (isComplete || (currentIndex !== -1 && index < currentIndex)) {
          className += " done";
        } else if (!isFailed && index === currentIndex) {
          className += " active";
        } else if (isFailed && index === currentIndex) {
          className += " failed";
        }
        return (
          <div key={stage.status} className={className}>
            {stage.label}
          </div>
        );
      })}
    </div>
  );
}
