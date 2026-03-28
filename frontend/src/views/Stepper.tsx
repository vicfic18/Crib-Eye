interface Step {
  id: number
  label: string
}

interface StepperProps {
  steps: Step[]
  currentStep: number
  onStepClick: (step: number) => void
  highestVisited?: number
}

export default function Stepper({ steps, currentStep, onStepClick, highestVisited }: StepperProps) {
  const maxVisited = highestVisited ?? currentStep

  return (
    <div className="stepper">
      {steps.map((step, idx) => {
        const isActive = step.id === currentStep
        const isCompleted = step.id < currentStep
        const isVisited = step.id <= maxVisited
        const isClickable = isVisited

        return (
          <div className="stepper-node" key={step.id}>
            <button
              className={`stepper-btn${isClickable ? ' clickable' : ''}`}
              onClick={() => isClickable && onStepClick(step.id)}
              disabled={!isClickable}
              title={isClickable ? step.label : undefined}
            >
              <div
                className={`stepper-dot${isActive ? ' active' : ''}${isCompleted ? ' completed' : ''}`}
              />
              <span
                className={`stepper-step-num${isActive ? ' active' : ''}${isCompleted ? ' completed' : ''}`}
              >
                {String(step.id).padStart(2, '0')}
              </span>
              <span
                className={`stepper-label${isActive ? ' active' : ''}${isCompleted || isVisited ? ' completed' : ''}`}
              >
                {step.label}
              </span>
            </button>
            {idx < steps.length - 1 && (
              <div className="stepper-connector">
                <div
                  className="stepper-connector-fill"
                  style={{ width: isCompleted ? '100%' : '0%' }}
                />
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}
